#!/bin/bash
# Decrypt eCTF .enc packages to .zip files

cd "$(dirname "$0")/target_binaries" || exit 1

declare -A keys=(
  # [ccsf]="ca69f4a8b868bd8807744602f07e27b9"
  # [era]="38c1391363332641ca279e2ea0476b59"
  # [ucsc1]="81f0060fd44d09e076a06ba1d69ff4d0"
  # [dsu]="969761b72b998d7a92c95541093cc8e1"
  # [pesu2]="53c6c03d44a92894e0239f743b518f2a"
  # [byu]="2bac9699abe8c5b9892ec1a2fa3dff1b"
  # [cwru]="34fdb9b4df7d0ff4d4f90bec7413676a"
  # [oc]="45c75083dcb9495abf18c21abba9fd94"
  # [epcc]="f9eb5271658f38d991c357a77daf7f28"
  # [duth]="8437587bddeae81bfb3a10d0f922d055"
  # [tufts]="86d4ad04c6f366342058984c8bd15cc5"
  # [cmu]="bfd16a626e77544a15a1465eae3a81b1"
  [utd]="0bfe0f641adcd8c51e7e1da1d3d7899a"
  [uscga1]="652398d786df88157c0544ec474ef28a"
)

for team in "${!keys[@]}"; do
  enc_file="${team}.enc"
  zip_file="${team}.zip"
  key="${keys[$team]}"

  if [ ! -f "$enc_file" ]; then
    echo "SKIP: $enc_file not found"
    continue
  fi

  echo -n "Decrypting $enc_file -> $zip_file ... "
  if openssl enc -d -aes-256-cbc -pbkdf2 -salt -k "$key" -in "$enc_file" -out "$zip_file"; then
    echo "OK"
    echo -n "Unzipping $zip_file -> ${team}/ ... "
    if unzip -q -o "$zip_file" -d "$team"; then
      echo "OK"
    else
      echo "FAILED"
    fi
  else
    echo "FAILED"
    rm -f "$zip_file"
  fi
done

echo "Done."
