#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

CIRCOM="${CIRCOM:-$ROOT_DIR/bin/circom}"
SNARKJS="$ROOT_DIR/node_modules/.bin/snarkjs"
ART="$ROOT_DIR/artifacts"

mkdir -p "$ART"

echo "[1/6] Compiling circuits/innocence.circom..."
"$CIRCOM" circuits/innocence.circom --r1cs --wasm --sym -o "$ART"

echo "[2/6] Inspecting R1CS info..."
"$SNARKJS" r1cs info "$ART/innocence.r1cs"

PTAU="$ART/pot15_final.ptau"
if [ ! -f "$PTAU" ]; then
  echo "[3/6] Generating deterministic development Powers of Tau (2^15)..."
  "$SNARKJS" powersoftau new bn128 15 "$ART/pot15_0000.ptau" >/dev/null
  "$SNARKJS" powersoftau contribute "$ART/pot15_0000.ptau" "$ART/pot15_0001.ptau"     --name="stealth-innocence-dev-phase1" -e="stealth-innocence-prover-dev-entropy-phase1-2026" >/dev/null
  "$SNARKJS" powersoftau prepare phase2 "$ART/pot15_0001.ptau" "$PTAU" >/dev/null
  rm -f "$ART/pot15_0000.ptau" "$ART/pot15_0001.ptau"
else
  echo "[3/6] Reusing existing $PTAU"
fi

echo "[4/6] Running Groth16 phase 2 setup..."
"$SNARKJS" groth16 setup "$ART/innocence.r1cs" "$PTAU" "$ART/innocence_0000.zkey" >/dev/null
"$SNARKJS" zkey contribute "$ART/innocence_0000.zkey" "$ART/innocence_final.zkey"   --name="stealth-innocence-dev-phase2" -e="stealth-innocence-prover-dev-entropy-phase2-2026" >/dev/null
rm -f "$ART/innocence_0000.zkey"

echo "[5/6] Exporting verification key..."
"$SNARKJS" zkey export verificationkey "$ART/innocence_final.zkey" "$ART/verification_key.json" >/dev/null

echo "[6/6] Exporting Solidity Groth16Verifier.sol..."
"$SNARKJS" zkey export solidityverifier "$ART/innocence_final.zkey" "$ROOT_DIR/contracts/src/Groth16Verifier.sol" >/dev/null

sed -i 's/pragma solidity >=0.7.0 <0.9.0;/pragma solidity ^0.8.28;/' "$ROOT_DIR/contracts/src/Groth16Verifier.sol"

echo "Done. Artifacts ready in $ART and contracts/src/Groth16Verifier.sol"
