/**
 * Pure JavaScript Local Outlier Factor (LOF) anomaly detector.
 * Based on Breunig et al. (2000) "LOF: Identifying Density-Based Local Outliers".
 */

function euclideanDistance(a, b) {
  let sum = 0;
  for (let i = 0; i < a.length; i++) {
    const d = a[i] - b[i];
    sum += d * d;
  }
  return Math.sqrt(sum);
}

export class LocalOutlierFactor {
  /**
   * @param {{ k?: number }} options
   */
  constructor({ k = 10 } = {}) {
    this.k = k;
    this.means = [];
    this.stds = [];
    this.points = [];
    this.kDistances = [];
    this.lrds = [];
    this.trained = false;
  }

  _normalize(point) {
    return point.map((v, i) => (v - this.means[i]) / (this.stds[i] || 1));
  }

  fit(data) {
    if (!data || data.length < 4) return;
    const n = data.length;
    const dims = data[0].length;
    const effectiveK = Math.min(this.k, n - 1);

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
      this.stds[d] = Math.sqrt(this.stds[d] / Math.max(1, n - 1)) || 1;
    }

    this.points = data.map((row) => this._normalize(row));
    this.effectiveK = effectiveK;

    // Precompute k-nearest neighbors and k-distance for every training point
    const neighborsList = new Array(n);
    this.kDistances = new Array(n);

    for (let i = 0; i < n; i++) {
      const dists = [];
      for (let j = 0; j < n; j++) {
        if (i === j) continue;
        dists.push({ idx: j, dist: euclideanDistance(this.points[i], this.points[j]) });
      }
      dists.sort((a, b) => a.dist - b.dist);
      const kDist = dists[effectiveK - 1].dist;
      this.kDistances[i] = kDist;
      neighborsList[i] = dists.filter((d) => d.dist <= kDist + 1e-9);
    }

    // Compute Local Reachability Density (LRD) for every training point
    this.lrds = new Array(n);
    for (let i = 0; i < n; i++) {
      const nbrs = neighborsList[i];
      let reachSum = 0;
      for (const nb of nbrs) {
        reachSum += Math.max(this.kDistances[nb.idx], nb.dist);
      }
      this.lrds[i] = nbrs.length / Math.max(reachSum, 1e-6);
    }

    this.trained = true;
  }

  /**
   * Returns { lof, score } where lof ~ 1.0 for normal density, > 1.5 for outlier,
   * and score is normalized to [0, 1].
   * @param {number[]} point
   */
  score(point) {
    if (!this.trained || this.points.length === 0) {
      return { lof: 1, score: 0.2 };
    }

    const norm = this._normalize(point);
    const dists = [];
    for (let j = 0; j < this.points.length; j++) {
      dists.push({ idx: j, dist: euclideanDistance(norm, this.points[j]) });
    }
    dists.sort((a, b) => a.dist - b.dist);

    const kDistP = dists[this.effectiveK - 1].dist;
    const nbrs = dists.filter((d) => d.dist <= kDistP + 1e-9);

    let reachSum = 0;
    for (const nb of nbrs) {
      reachSum += Math.max(this.kDistances[nb.idx], nb.dist);
    }
    const lrdP = nbrs.length / Math.max(reachSum, 1e-6);

    let lrdRatioSum = 0;
    for (const nb of nbrs) {
      lrdRatioSum += this.lrds[nb.idx] / lrdP;
    }
    const lof = lrdRatioSum / nbrs.length;

    // Map LOF [1.0 .. 4.0+] cleanly into [0 .. 1]
    const normalizedScore = Math.max(0, Math.min(1, 1 - 1 / (1 + Math.max(0, lof - 1.15) * 0.7)));
    return {
      lof: Number(lof.toFixed(3)),
      score: Number(normalizedScore.toFixed(3)),
    };
  }
}
