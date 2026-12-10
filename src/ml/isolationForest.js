/**
 * Pure JavaScript Isolation Forest for real-time HTTP behavioural anomaly detection.
 * Based on Liu, Ting, and Zhou (2008) "Isolation Forest".
 */

function harmonicNumber(n) {
  if (n <= 1) return 0;
  return Math.log(n) + 0.5772156649; // Euler-Mascheroni constant
}

/**
 * Average path length of unsuccessful search in a Binary Search Tree of size n.
 */
function cFactor(n) {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  return 2 * harmonicNumber(n - 1) - (2 * (n - 1)) / n;
}

function buildTree(data, currentDepth, maxDepth) {
  const n = data.length;
  if (currentDepth >= maxDepth || n <= 1) {
    return { type: 'external', size: n };
  }

  const numFeatures = data[0].length;
  // Pick a random feature that has variance in the current subset
  const featureOrder = Array.from({ length: numFeatures }, (_, i) => i);
  for (let i = featureOrder.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [featureOrder[i], featureOrder[j]] = [featureOrder[j], featureOrder[i]];
  }

  let splitFeature = -1;
  let minVal = Infinity;
  let maxVal = -Infinity;

  for (const f of featureOrder) {
    let fMin = Infinity;
    let fMax = -Infinity;
    for (let i = 0; i < n; i++) {
      const v = data[i][f];
      if (v < fMin) fMin = v;
      if (v > fMax) fMax = v;
    }
    if (fMax > fMin) {
      splitFeature = f;
      minVal = fMin;
      maxVal = fMax;
      break;
    }
  }

  if (splitFeature === -1) {
    return { type: 'external', size: n };
  }

  const splitValue = minVal + Math.random() * (maxVal - minVal);
  const left = [];
  const right = [];
  for (let i = 0; i < n; i++) {
    if (data[i][splitFeature] < splitValue) {
      left.push(data[i]);
    } else {
      right.push(data[i]);
    }
  }

  return {
    type: 'internal',
    splitFeature,
    splitValue,
    left: buildTree(left, currentDepth + 1, maxDepth),
    right: buildTree(right, currentDepth + 1, maxDepth),
  };
}

function pathLength(point, node, currentDepth) {
  if (node.type === 'external') {
    return currentDepth + cFactor(node.size);
  }
  if (point[node.splitFeature] < node.splitValue) {
    return pathLength(point, node.left, currentDepth + 1);
  }
  return pathLength(point, node.right, currentDepth + 1);
}

export class IsolationForest {
  /**
   * @param {{ numTrees?: number, sampleSize?: number }} options
   */
  constructor({ numTrees = 60, sampleSize = 128 } = {}) {
    this.numTrees = numTrees;
    this.sampleSize = sampleSize;
    this.trees = [];
    this.effectiveSampleSize = sampleSize;
    this.means = [];
    this.stds = [];
    this.trained = false;
  }

  /**
   * Fit the forest on an array of numeric feature vectors.
   * @param {number[][]} data
   */
  fit(data) {
    if (!data || data.length === 0) return;

    const numFeatures = data[0].length;
    const n = data.length;

    // Compute per-feature mean and std for z-normalization
    this.means = new Array(numFeatures).fill(0);
    this.stds = new Array(numFeatures).fill(0);

    for (let i = 0; i < n; i++) {
      for (let f = 0; f < numFeatures; f++) {
        this.means[f] += data[i][f];
      }
    }
    for (let f = 0; f < numFeatures; f++) {
      this.means[f] /= n;
    }

    for (let i = 0; i < n; i++) {
      for (let f = 0; f < numFeatures; f++) {
        const diff = data[i][f] - this.means[f];
        this.stds[f] += diff * diff;
      }
    }
    for (let f = 0; f < numFeatures; f++) {
      this.stds[f] = Math.sqrt(this.stds[f] / Math.max(1, n - 1)) || 1;
    }

    const normalized = data.map((row) => this._normalize(row));
    this.effectiveSampleSize = Math.min(this.sampleSize, n);
    const maxDepth = Math.ceil(Math.log2(Math.max(2, this.effectiveSampleSize)));

    this.trees = [];
    for (let t = 0; t < this.numTrees; t++) {
      const subsample = this._subsample(normalized, this.effectiveSampleSize);
      this.trees.push(buildTree(subsample, 0, maxDepth));
    }
    this.trained = true;
  }

  _normalize(point) {
    return point.map((val, f) => (val - this.means[f]) / (this.stds[f] || 1));
  }

  _subsample(data, size) {
    const copy = data.slice();
    for (let i = copy.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [copy[i], copy[j]] = [copy[j], copy[i]];
    }
    return copy.slice(0, size);
  }

  /**
   * Compute anomaly score in [0, 1]. Closer to 1 => strong anomaly, ~0.5 => normal, <0.5 => very typical.
   * @param {number[]} point
   * @returns {number}
   */
  score(point) {
    if (!this.trained || this.trees.length === 0) return 0.5;

    const norm = this._normalize(point);
    let totalPath = 0;
    for (let t = 0; t < this.trees.length; t++) {
      totalPath += pathLength(norm, this.trees[t], 0);
    }
    const avgPath = totalPath / this.trees.length;
    const c = cFactor(this.effectiveSampleSize);
    if (c === 0) return 0.5;

    return Math.pow(2, -avgPath / c);
  }
}
