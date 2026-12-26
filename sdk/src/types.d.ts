declare module "circomlibjs" {
  export interface PoseidonHasher {
    (inputs: (bigint | number | string)[]): Uint8Array;
    F: {
      toObject(val: Uint8Array): bigint;
    };
  }
  export function buildPoseidon(): Promise<PoseidonHasher>;
  export const poseidonContract: {
    createCode(nInputs: number): string;
    generateABI(nInputs: number): unknown[];
  };
}

declare module "snarkjs" {
  export interface Groth16Proof {
    pi_a: string[];
    pi_b: string[][];
    pi_c: string[];
    protocol: string;
    curve: string;
  }
  export const groth16: {
    fullProve(
      input: Record<string, unknown>,
      wasmFile: string,
      zkeyFile: string
    ): Promise<{ proof: Groth16Proof; publicSignals: string[] }>;
    verify(
      vkey: Record<string, unknown>,
      publicSignals: string[],
      proof: Groth16Proof
    ): Promise<boolean>;
    exportSolidityCallData(proof: Groth16Proof, publicSignals: string[]): Promise<string>;
  };
}
