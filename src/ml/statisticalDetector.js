/**
 * Statistical Anomaly Detector using per-feature baseline Z-scores.
 * Identifies significant deviations in request rate, timing, entropy, and error patterns.
 */

export class StatisticalDetector {
  /**
   * @param {string[]} featureNames
   */
  constructor(featureNames = []) {
    this.featureNames = featureNames;
    this.means = [];
    this.stds = [];
    this.trained = false;
  }

  fit(data) {
    if (!data || data.length === 0) return;
    const n = data.length;
    const dims = data[0].length;

    this.means = new Array(dims).fill(0);
    this.stds = new Array(dims).fill(0);

    for (let i = 0; i < n; i++) {
      for (let d = 0; d < dims; d++) this.means[d] += data[i][d];
    }
    for (let d = 0; d < dims; d++) this.means[d] /= n;

    for (let i = 0; i < n; i++) {
      for (let d = 0; d < dims; d++) {
        const diff = data[i][d] - this.means[d];
        this.stds[d] += diff * diff;
      }
    }
    for (let d = 0; d < dims; d++) {
      // Floor std dev to avoid extreme Z-scores on near-constant baseline features like sensitivePathRatio
      this.stds[d] = Math.max(0.15, Math.sqrt(this.stds[d] / Math.max(1, n - 1)));
    }
    this.trained = true;
  }

  /**
   * Evaluate Z-score deviations across features.
   * @param {number[]} vector
   * @returns {{ score: number, maxZ: number, zScores: Record<string, number>, topFeature: string }}
   */
  score(vector) {
    if (!this.trained) {
      return { score: 0, maxZ: 0, zScores: {}, topFeature: '' };
    }

    const zScores = {};
    let maxZ = 0;
    let sumSqPosZ = 0;
    let topFeature = '';

    for (let i = 0; i < vector.length; i++) {
      const name = this.featureNames[i] || `f${i}`;
      const rawZ = (vector[i] - this.means[i]) / this.stds[i];
      // For inter-arrival time (index 1) and jitter (index 2), *smaller* than baseline is suspicious too
      const effectiveZ = i === 1 || i === 2 ? Math.abs(rawZ) : Math.max(0, rawZ);
      zScores[name] = Number(effectiveZ.toFixed(2));
      sumSqPosZ += Math.min(36, effectiveZ * effectiveZ);
      if (effectiveZ > maxZ) {
        maxZ = effectiveZ;
        topFeature = name;
      }
    }

    const rmsZ = Math.sqrt(sumSqPosZ / Math.max(1, vector.length));
    // Smooth sigmoid-like mapping into [0, 1]
    const score = Math.max(0, Math.min(1, 1 - Math.exp(-Math.max(0, rmsZ - 0.8) * 0.45)));

    return {
      score: Number(score.toFixed(3)),
      maxZ: Number(maxZ.toFixed(2)),
      zScores,
      topFeature,
    };
  }
}
