import { MAX_LEAVES, TREE_DEPTH } from "./constants.js";
import { assertInField, poseidon2 } from "./poseidon.js";

export interface MerkleProof {
  leaf: bigint;
  index: number;
  root: bigint;
  pathElements: bigint[];
  pathIndices: number[];
}

/**
 * Deterministic fixed-depth Poseidon(2) Merkle tree matching StealthInnocencePool._insertLeaf bit-for-bit.
 */
export class PoseidonMerkleTree {
  public readonly depth: number;
  private readonly zeros: bigint[];
  private readonly layers: bigint[][];

  private constructor(depth: number, zeros: bigint[]) {
    this.depth = depth;
    this.zeros = zeros;
    this.layers = Array.from({ length: depth + 1 }, () => []);
  }

  static async create(depth: number = TREE_DEPTH): Promise<PoseidonMerkleTree> {
    const zeros: bigint[] = new Array(depth + 1);
    zeros[0] = 0n;
    for (let i = 1; i <= depth; i++) {
      zeros[i] = await poseidon2(zeros[i - 1], zeros[i - 1]);
    }
    return new PoseidonMerkleTree(depth, zeros);
  }

  static async fromLeaves(leaves: bigint[], depth: number = TREE_DEPTH): Promise<PoseidonMerkleTree> {
    const tree = await PoseidonMerkleTree.create(depth);
    await tree.insertBatch(leaves);
    return tree;
  }

  get leafCount(): number {
    return this.layers[0].length;
  }

  get root(): bigint {
    const top = this.layers[this.depth];
    return top.length === 0 ? this.zeros[this.depth] : top[0];
  }

  indexOf(leaf: bigint): number {
    return this.layers[0].indexOf(leaf);
  }

  async insert(leaf: bigint): Promise<number> {
    assertInField(leaf, "merkle leaf");
    const index = this.layers[0].length;
    if (index >= 1 << this.depth || index >= MAX_LEAVES) {
      throw new RangeError("Merkle tree capacity exceeded");
    }

    this.layers[0].push(leaf);
    let currentIndex = index;
    let currentHash = leaf;

    for (let level = 0; level < this.depth; level++) {
      const isRight = (currentIndex & 1) === 1;
      const siblingIndex = isRight ? currentIndex - 1 : currentIndex + 1;
      const sibling =
        siblingIndex < this.layers[level].length ? this.layers[level][siblingIndex] : this.zeros[level];

      const left = isRight ? sibling : currentHash;
      const right = isRight ? currentHash : sibling;
      currentHash = await poseidon2(left, right);

      const parentIndex = currentIndex >> 1;
      this.layers[level + 1][parentIndex] = currentHash;
      currentIndex = parentIndex;
    }

    return index;
  }

  async insertBatch(leaves: bigint[]): Promise<void> {
    for (const leaf of leaves) {
      await this.insert(leaf);
    }
  }

  getProof(index: number): MerkleProof {
    if (index < 0 || index >= this.layers[0].length) {
      throw new RangeError(`Leaf index ${index} out of bounds`);
    }

    const pathElements: bigint[] = [];
    const pathIndices: number[] = [];
    let currentIndex = index;

    for (let level = 0; level < this.depth; level++) {
      const isRight = (currentIndex & 1) === 1;
      const siblingIndex = isRight ? currentIndex - 1 : currentIndex + 1;
      const sibling =
        siblingIndex < this.layers[level].length ? this.layers[level][siblingIndex] : this.zeros[level];
      pathElements.push(sibling);
      pathIndices.push(isRight ? 1 : 0);
      currentIndex >>= 1;
    }

    return {
      leaf: this.layers[0][index],
      index,
      root: this.root,
      pathElements,
      pathIndices,
    };
  }

  static async verifyProof(proof: MerkleProof): Promise<boolean> {
    let hash = proof.leaf;
    for (let i = 0; i < proof.pathElements.length; i++) {
      const bit = proof.pathIndices[i];
      if (bit !== 0 && bit !== 1) return false;
      hash = bit === 0 ? await poseidon2(hash, proof.pathElements[i]) : await poseidon2(proof.pathElements[i], hash);
    }
    return hash === proof.root;
  }
}
