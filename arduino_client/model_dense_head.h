#ifndef MODEL_DENSE_HEAD_H
#define MODEL_DENSE_HEAD_H

#include "config.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <math.h>

/**
 * @brief On-Device Transfer Learning Dense Classification Head
 * Paper Reference: Section IV-B & Table III/IV
 * - Pre-trained int8-quantized MobileNetV1 (alpha=0.25) backbone produces
 *   256-dim pooled feature embeddings in SRAM.
 * - Trainable dense head mapped to exact 12,912 serialized bytes:
 *     W1[50][256] (12,800 B) + b1[50] (50 B) + W2[50] (50 B) + b2 (1 B) + header[11] = 12,912 B
 * - Working float32 shadow buffer (51,604 B) + int8 weights (12,912 B) = 64,516 B
 *   strictly within the 68.0 KB (69,632 B) SRAM Model Parameters & Buffers budget.
 */

class DenseClassificationHead {
public:
    static constexpr size_t EMB_DIM = 256;
    static constexpr size_t HIDDEN_DIM = 50;
    static constexpr size_t W1_OFFSET = 0;
    static constexpr size_t B1_OFFSET = EMB_DIM * HIDDEN_DIM;              // 12,800
    static constexpr size_t W2_OFFSET = B1_OFFSET + HIDDEN_DIM;            // 12,850
    static constexpr size_t B2_OFFSET = W2_OFFSET + HIDDEN_DIM;            // 12,900
    static constexpr size_t HDR_OFFSET = B2_OFFSET + 1;                    // 12,901 (11 B metadata)
    static constexpr float QUANT_SCALE = 1.0f / 64.0f;                     // [-127..127] -> [-1.984..+1.984]

    int8_t weights[DENSE_WEIGHTS_SIZE];
    float learning_rate;

private:
    // Persistent high-precision shadows for SGD convergence without quantization collapse
    float w1_f[HIDDEN_DIM][EMB_DIM];
    float b1_f[HIDDEN_DIM];
    float w2_f[HIDDEN_DIM];
    float b2_f;

    static int8_t quantize_i8(float v) {
        float scaled = v / QUANT_SCALE;
        if (scaled > 127.0f) return 127;
        if (scaled < -127.0f) return -127;
        return (int8_t)(scaled >= 0.0f ? (scaled + 0.5f) : (scaled - 0.5f));
    }

    void dequantize_from_bytes() {
        for (size_t j = 0; j < HIDDEN_DIM; ++j) {
            for (size_t i = 0; i < EMB_DIM; ++i) {
                w1_f[j][i] = (float)weights[W1_OFFSET + j * EMB_DIM + i] * QUANT_SCALE;
            }
            b1_f[j] = (float)weights[B1_OFFSET + j] * QUANT_SCALE;
            w2_f[j] = (float)weights[W2_OFFSET + j] * QUANT_SCALE;
        }
        b2_f = (float)weights[B2_OFFSET] * QUANT_SCALE;
    }

    void serialize_to_bytes() {
        for (size_t j = 0; j < HIDDEN_DIM; ++j) {
            for (size_t i = 0; i < EMB_DIM; ++i) {
                weights[W1_OFFSET + j * EMB_DIM + i] = quantize_i8(w1_f[j][i]);
            }
            weights[B1_OFFSET + j] = quantize_i8(b1_f[j]);
            weights[W2_OFFSET + j] = quantize_i8(w2_f[j]);
        }
        weights[B2_OFFSET] = quantize_i8(b2_f);
        // Deterministic version tag in metadata trailer
        weights[HDR_OFFSET + 0] = 0x46; // 'F'
        weights[HDR_OFFSET + 1] = 0x4C; // 'L'
        weights[HDR_OFFSET + 2] = 0x01; // v1
    }

public:
    DenseClassificationHead() : learning_rate(FL_LEARNING_RATE), b2_f(0.0f) {
        reset_deterministic_init();
    }

    void reset_deterministic_init() {
        memset(weights, 0, sizeof(weights));
        for (size_t j = 0; j < HIDDEN_DIM; ++j) {
            b1_f[j] = 0.0f;
            w2_f[j] = ((j % 2 == 0) ? 0.08f : -0.08f);
            for (size_t i = 0; i < EMB_DIM; ++i) {
                // Small deterministic Xavier-scale init avoiding symmetry trap
                uint32_t mix = (uint32_t)((j * 131U + i * 17U + 7U) % 29U);
                w1_f[j][i] = ((float)mix - 14.0f) * 0.005f;
            }
        }
        b2_f = 0.0f;
        serialize_to_bytes();
    }

    void load_global_model(const uint8_t *new_weights, size_t len) {
        if (new_weights && len == DENSE_WEIGHTS_SIZE) {
            memcpy(weights, new_weights, DENSE_WEIGHTS_SIZE);
            dequantize_from_bytes();
        }
    }

    void commit_loaded_weights() {
        dequantize_from_bytes();
    }

    void restore_bytes_from_shadow() {
        serialize_to_bytes();
    }

    float predict_prob(const int8_t *features) const {
        float logit = b2_f;
        for (size_t j = 0; j < HIDDEN_DIM; ++j) {
            float h = b1_f[j];
            for (size_t i = 0; i < EMB_DIM; ++i) {
                h += w1_f[j][i] * ((float)features[i] / 128.0f);
            }
            if (h > 0.0f) {
                logit += w2_f[j] * h;
            }
        }
        if (logit > 20.0f) return 1.0f;
        if (logit < -20.0f) return 0.0f;
        return 1.0f / (1.0f + expf(-logit));
    }

    float compute_bce_loss(const int8_t *features, int label) const {
        float p = predict_prob(features);
        if (p < 1e-6f) p = 1e-6f;
        if (p > 1.0f - 1e-6f) p = 1.0f - 1e-6f;
        return label == 1 ? -logf(p) : -logf(1.0f - p);
    }

    /**
     * @brief Genuine minibatch B=1 SGD step across E local epochs with backpropagation.
     */
    float train_sgd(const int8_t *features, int label, int epochs) {
        if (!features || epochs <= 0) return 0.0f;
        float last_loss = 0.0f;
        float hidden[HIDDEN_DIM];

        for (int e = 0; e < epochs; ++e) {
            float logit = b2_f;
            for (size_t j = 0; j < HIDDEN_DIM; ++j) {
                float h = b1_f[j];
                for (size_t i = 0; i < EMB_DIM; ++i) {
                    h += w1_f[j][i] * ((float)features[i] / 128.0f);
                }
                hidden[j] = (h > 0.0f) ? h : 0.0f;
                logit += w2_f[j] * hidden[j];
            }

            float p = 1.0f / (1.0f + expf(-(logit > 20.0f ? 20.0f : (logit < -20.0f ? -20.0f : logit))));
            float y = (label != 0) ? 1.0f : 0.0f;
            float d_logit = p - y;
            last_loss = -(y * logf(p < 1e-6f ? 1e-6f : p) + (1.0f - y) * logf((1.0f - p) < 1e-6f ? 1e-6f : (1.0f - p)));

            b2_f -= learning_rate * d_logit;
            for (size_t j = 0; j < HIDDEN_DIM; ++j) {
                float w2_old = w2_f[j];
                w2_f[j] -= learning_rate * (d_logit * hidden[j]);
                if (hidden[j] > 0.0f) {
                    float d_h = d_logit * w2_old;
                    b1_f[j] -= learning_rate * d_h;
                    for (size_t i = 0; i < EMB_DIM; ++i) {
                        w1_f[j][i] -= learning_rate * (d_h * ((float)features[i] / 128.0f));
                    }
                }
            }
        }

        serialize_to_bytes();
        return last_loss;
    }

    /**
     * @brief Multi-sample SGD training over n_samples local embeddings (B=1, E epochs).
     */
    float train_sgd_dataset(const int8_t *features_matrix, const int *labels, size_t n_samples, int epochs) {
        if (!features_matrix || !labels || n_samples == 0 || epochs <= 0) return 0.0f;
        float total_loss = 0.0f;
        for (int e = 0; e < epochs; ++e) {
            total_loss = 0.0f;
            for (size_t s = 0; s < n_samples; ++s) {
                total_loss += train_sgd(features_matrix + s * EMB_DIM, labels[s], 1);
            }
        }
        return total_loss / (float)n_samples;
    }
};

#endif // MODEL_DENSE_HEAD_H
