# Bliviant

Create cryptographic proof packages for files, optionally encrypt them for a recipient, and timestamp the manifest using an RFC 3161 TSA.

## Features

- Creates a normalized TAR archive.
- Generates SHA-256 digests for the archive and its files.
- Signs the manifest using a temporary RSA key.
- Requests an RFC 3161 timestamp from DigiCert.
- Encrypts the description using RSA-OAEP/SHA-256.
- Optionally encrypts the archive using AES-256-CTR with HMAC-SHA-256 authentication.
- Restores and verifies the proof package.

## Cryptography

| Operation | Algorithm |
| --- | --- |
| Hashing | SHA-256 |
| Manifest signature | RSA / SHA-256 |
| Timestamp | RFC 3161 |
| Description encryption | RSA-OAEP / SHA-256 |
| Archive encryption | AES-256-CTR |
| Archive authentication | HMAC-SHA-256 |
| Key wrapping | RSA-OAEP / SHA-256 |

Archive encryption uses independently generated AES and HMAC keys. They are combined and wrapped with the recipient's RSA public key. The HMAC is verified before decryption.

Each package contains a temporary signing public key. Its signature verifies against that key, but the key itself does not establish signer identity.

## Requirements

- Bash
- OpenSSL
- GNU tar and coreutils
- `ssh-keygen`
- `curl`
- `xxd`
- `tput`
- System CA certificates

## Usage

Place the files to package in `input/<REPO_NAME>/`.

Create an encrypted proof package:

```bash
./run_encrypt.sh
```

Reveal and verify it:

```bash
./run_decrypt.sh
```

The default output package is:

```text
output/bling_proof.tar.bz2
```

Restored files are written to:

```text
output/bling_proof/
```

### Sample log

### Encrypt
```
✔ ~/Desktop/Bliviant [main|● 1✚ 5…1] 
04:26 $ '/home/mmmm/Desktop/Bliviant/run_encrypt.sh' 
Checking requirements...
WORKDIR=/home/mmmm/Desktop/Bliviant
REPO_NAME=bling
CREATE_SCRIPT=/home/mmmm/Desktop/Bliviant/create/create_proof.sh
PRIVKEY_PATH=/home/mmmm/.ssh/sshkfd1
All requirements passed.
Built arguments: /home/mmmm/Desktop/Bliviant
/home/mmmm/Desktop/Bliviant/input/bling
--encrypt-archive
.......+.......+........+..........+.........+..+.+............+..+.........+................+...+.....+.+......+........+...+.......+...........+..........+..+...+.+.....+.+..+.......+...+..+.+........+....+...+..+..........+.....+.+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++*........+...+.....+.......+......+..+............+...+....+.........+...........+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++*..+...........+.+..+............+.+.................+.....................+..........+.........+..+......+..........+..+......+....+...........+........................+..................+...............+.........................+.....+............+.+...............+..+...+.......+.....+..........+................................+................+..+...+.........+............+...+.......+........+..........+...+........+..........+..+...............+....+.....................+........+......+...+...+...................+...........+............+.......+.........+............+..+.............+..+.+......+.....+.+........+....+..................+...............+..............+...+.+............+..+.+.........+.....+.+...........+....+......+........+...+...+....+..+...................+.........+......+............+..............+...+................+.........+.....+......+.+......+...+..+.........+..........+...........+.......+.....+.....................+...................+...............+......+..+...+.......+.....+.......+..+..........+...+...+........................+.........+...........+.........+.+...+..+.....................+............+......+.....................+................+.................+..................+......................+...........+.+...+......+..+...+....+......+.................+..........+..+..........+........+.......+..+...............+....+....................+.+........+............................+..+......+..........+..........................+......+...+.+....................+.........+..........+..+.........+.........+..........+...........+....+..............+..........+......+..+..................+..........+......+........+.......+......+..................+......+...+..................+...............+...+...............+..+...+.......+.........+..................+.....+...+....+........+..................+............+......+.+...............+...+...........+.+......+.................................+............+.....+.......+......+.....................+.....+.........+...................+......+.........+.....+...+...+..........+.....+.................................................................................................+.........+......+........+.......+..............+.....................+.........+...+.....................+.......+........+.........+.......+.....+...+.......+...+.....+......+..........+...........+.+..+..........+......+..+....+......+..+...+...................+.............................+......+......+.........+......+.........+...+..................+...+.........+...............+...+...+.+......+.....+.........+.+........................+..............+....+............+.........+.....+...................+...+..................+.........+.....+.+...........+..................+.+..+...+....+.....+.+.....................+...+..+................+..............+.+...+.....................+...+......+......+...+.....+.......+......+..+............+...................+.........+...+............+......+.....+.......+...+..+.........................+........................+.........+..+.............+..............+.+......+......+........+.+..............+.........+...+...+......+.....................+.............+...............+......+.....................+..+............+.............+...+..+.......+.....+.........+............+.......+.....................+..+...+......+................+..............+.........+.......+...+............+.........+.........+.........+...........................+................................................+.....+............+...+..........+.....+.+..........................+.+........+....+.....+.......+...+...+.....+...............+....+...+.....+...+............+......+....+......+......+...........+......................+......+..............................+.....+.....................+.........+......+..........+.....................+............+......+..+......................+.....................+................................+...+....+........+..........+.........+...+..+.........+.+..............+......+.+...................................+.........+....+.........+........+............+.............+...+..+.......+...........+................+.....+......+.............+.....+....+...........................+........+.+.....................+.....+..........+......+..+...............................................................+....+.........+......+.....+...+...+.........+......+....+..................+..+...................+............+..+...+...................+.....+...+.............+........+......+................+.....+.......+..+....+............+...+.........+...+........+......+....+.....+.+...+...+....................+.........+......+.......+........+....+...........+.......+..+................+..+.......+...+........+.......+...+........+......+....+..+.......+...........+....+......+...........+..................+.+.....+.........+...+...+.+......+........+........................+......+..........+.........+.................+.............+...+.........+.........+.....+.........+.+..+......................+....................+...............+.............+............................................+......+..........+........+......+.+........+.+......+.....+....+.....+...+.......+...+........+..........+.....+............+...+.......+....................+............+....+.........+........+..................+.......+.........+...........+....+........+.....................+.+........+.+..+.......+.....+......+..........+..............+................+......+....................+.+.........+...............+........+...+..............................+.......+..+...+.............+.........+..............+.+.....+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
.........+........+.......+..+...+...+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++*..+.....+.+............+..+...+...+..........+...+..+...............+....+.........+......+...+.....+.+..+...+.+...+......+.....+......+...+...+.......+.....+......+.+...+..+......+.........+....+..+.......+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++*.............+....+.....+...............+.+.....+..........................................+.......+........+.......+...............+.................+...............+..........+...+..+....+...........+...+...............+...........................+...+..................+..............................+.............+.........+.....+.......+......+...+.....+.+...+.....+.+...........+...+.............+........+........................+.......+...............+.........+..+...................+.........................................+...+....+..+...............+........................+.........+.............+........+.+..............+..........+.........+...+..+........................................+......+...............+.....+....+.......................+..........+..+.+..+.......+..+...+...............+.+..+............+......+............+....+........+.......+.........+..+...+...................+..................+............+.................+.+...+..+.......+..+.........+.+...+......+..+.......+.....+..................+..........+.................+.......+.........+.........+................................+.........................+.........+.....+.+..............+.........+.+.................+..............................+....+...+..+....+............+.....+............+.+.....................+..................+......+.....................+...+..+....+.........+........+....+...............+...............+......................................+............+.........+............+.......+............+........+.+.........+...+.....+.........+.....................+....+.....+....+..+...............+...+......................+...+.....+....+..+..........+.....+..................+.......+........+...+..........+..............+...+.......+.........+..+.......+...+.....+.............+...............+........................+......+..+...+.+......+...+........................+.....+......+.......+............+...+.....+....+........+................+...............+......+........+..........+...............+....................+...+...............+........................+.+..+......+...............+......................+..................+..+.........+......+...+..........+............+..+.+.....+..........+......+......+.....+.......+...........+......+.+..+..........+.....+...............+.......+.....+...+.......+.......................+...+.......+...+....................+.............+............+...+.....+...............+...............+.+...+..+......+...............+.........+....+.................+....+........+......+.....................+......+....+........+.......+.....+......+.......+...............+......+..+..........+..+.......+......+...+..............+.+..+.........+.+.....+...+.....................+.+..+.......+.........+............+...............+..................+..+........................+..................+.........................+...+........+.+....................+.+..+......+.+.....+...+...+...........................+.+.................+............+.+......+..........................+.......+...+.........+..............+......+...+...+......................................................+.+...+.........+..+........................................+...........+....+...............+.....+..............................+...+.......+...+...........................+........+.......+.....................+...+.....+.........+......................+...+...........+...................+.....+......+...............+......................+..+...............+...+.......+..+......+...+..........+..+.........+.........+.+...+.................+.+..+.+...........+..........+...+...+..+.................................+............+.......+......+..+............+...+......+......+.............+...........+....+......+.....+....+...+...........................+...............+...+........+......+.+..+.......+........+.......+...+...+...+..+............+...+.......+........+..........+..+..........+...+..+......+............+...+.+...+........+...+.....................+.................................+.+................................+............+...+....+.....+.............+...+...+..+.........+................+............+......+.....+.....................+.........+.+...........+.........+.............+.....+.......+..............+....+..+.........+.......+....................+.........+....+.........+..+...............................+........+.........+.+......+..........................+...............+.................................+............+.......+...........+......+.+..+............+.....................+...+..........+.....................+..............+.+...+......+.................+...................+...+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
Using configuration from /usr/lib/ssl/openssl.cnf
Using configuration from /usr/lib/ssl/openssl.cnf
Warning: certificate from '/home/mmmm/Desktop/Bliviant/output/proof_bling_20251228T032653Z/tsa_chain_untrusted.pem' with subject '/C=US/O=DigiCert, Inc./CN=DigiCert SHA256 RSA4096 Timestamp Responder 2025 1' is not a CA cert
Verification: OK
NOTICE: TSA timestamp using http://timestamp.digicert.com
	 Timestamp verified successfully.
	 The TSA certificate is not a CA certificate.
	 Timestamping authorities issue certificates only for signing timestamps, not for acting as a root CA.
	 To manually verify, you can run:

   $ [EXAMPLE] openssl ts -verify -data "OUTDIR/PROOF_MANIFEST.txt" -in "OUTDIR/PROOF_MANIFEST.txt.tsr" -CAfile /etc/ssl/certs/ca-certificates.crt -untrusted "OUTDIR/tsa_chain_untrusted.pem"

Enter pass phrase for /home/mmmm/.ssh/sshkfd1:
NOTICE: Final proof archive: /home/mmmm/Desktop/Bliviant/output/bling_proof.tar.bz2
✔ ~/Desktop/Bliviant [main|✚ 6…1] 
04:35 $ '/home/mmmm/Desktop/Bliviant/run_decrypt.sh' 
INFO: Checking requirements...
 PROOF_ARCHIVE=/home/mmmm/Desktop/Bliviant/output/bling_proof.tar.bz2
 REVEAL_SCRIPT=/home/mmmm/Desktop/Bliviant/reveal/reveal_proof.sh
 PRIVKEY_PATH=/home/mmmm/.ssh/sshkfd1
 WORKDIR=/home/mmmm/Desktop/Bliviant
 REVEAL_OUTPUT_DIR=/home/mmmm/Desktop/Bliviant/output/bling_proof
SUCCESS: All requirements passed.
NOTICE: Running OpenSSL: openssl
pkeyutl-decrypt-inkey/home/mmmm/.ssh/sshkfd1
-pkeyoptrsa_padding_mode:oaep-pkeyoptrsa_oaep_md:sha256
-in/tmp/tmp.WqUdh2UyqE/description.enc-out/home/mmmm/Desktop/Bliviant/output/bling_proof/README_PROOF.txt
Enter pass phrase for /home/mmmm/.ssh/sshkfd1:
Enter pass phrase for /home/mmmm/.ssh/sshkfd1:
Verified OK
Using configuration from /usr/lib/ssl/openssl.cnf
Verification: OK
/home/mmmm/Desktop/Bliviant/input/bling/bin/sparcle_calc: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeCache.txt: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/3.28.3/CMakeCXXCompiler.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/3.28.3/CMakeDetermineCompilerABI_CXX.bin: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/3.28.3/CMakeSystem.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/3.28.3/CompilerIdCXX/a.out: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/3.28.3/CompilerIdCXX/CMakeCXXCompilerId.cpp: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/cmake.check_cache: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/CMakeConfigureLog.yaml: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/CMakeDirectoryInformation.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/CMakeRuleHashes.txt: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/Makefile2: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/Makefile.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/my_clean.dir/build.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/my_clean.dir/cmake_clean.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/my_clean.dir/compiler_depend.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/my_clean.dir/compiler_depend.ts: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/my_clean.dir/DependInfo.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/my_clean.dir/progress.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/progress.marks: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/build.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/cmake_clean.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/compiler_depend.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/compiler_depend.ts: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/DependInfo.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/depend.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/flags.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/link.txt: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/progress.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/src/sparcle_calc/main.cpp.o: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/src/sparcle_calc/main.cpp.o.d: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/TargetDirectories.txt: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/cmake_install.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build_cmake.sh: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/compile_commands.json: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/Makefile: OK
/home/mmmm/Desktop/Bliviant/input/bling/clean_cmake.sh: OK
/home/mmmm/Desktop/Bliviant/input/bling/CMakeLists.txt: OK
/home/mmmm/Desktop/Bliviant/input/bling/diamonds.db: OK
/home/mmmm/Desktop/Bliviant/input/bling/src/sparcle_calc/main.cpp: OK
Restore complete: /home/mmmm/Desktop/Bliviant/output/bling_proof
INFO: Comparing original proof vs decrypted/revealed proof:
SUCCESS: Proofs match.
✔ ~/Desktop/Bliviant [main|✚ 6…3] 
04:40 $ 

```
### Decrypt
```
✔ ~/Desktop/Bliviant [main|✚ 6…1] 
04:35 $ '/home/mmmm/Desktop/Bliviant/run_decrypt.sh' 
INFO: Checking requirements...
 PROOF_ARCHIVE=/home/mmmm/Desktop/Bliviant/output/bling_proof.tar.bz2
 REVEAL_SCRIPT=/home/mmmm/Desktop/Bliviant/reveal/reveal_proof.sh
 PRIVKEY_PATH=/home/mmmm/.ssh/sshkfd1
 WORKDIR=/home/mmmm/Desktop/Bliviant
 REVEAL_OUTPUT_DIR=/home/mmmm/Desktop/Bliviant/output/bling_proof
SUCCESS: All requirements passed.
NOTICE: Running OpenSSL: openssl
pkeyutl-decrypt-inkey/home/mmmm/.ssh/sshkfd1
-pkeyoptrsa_padding_mode:oaep-pkeyoptrsa_oaep_md:sha256
-in/tmp/tmp.WqUdh2UyqE/description.enc-out/home/mmmm/Desktop/Bliviant/output/bling_proof/README_PROOF.txt
Enter pass phrase for /home/mmmm/.ssh/sshkfd1:
Enter pass phrase for /home/mmmm/.ssh/sshkfd1:
Verified OK
Using configuration from /usr/lib/ssl/openssl.cnf
Verification: OK
/home/mmmm/Desktop/Bliviant/input/bling/bin/sparcle_calc: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeCache.txt: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/3.28.3/CMakeCXXCompiler.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/3.28.3/CMakeDetermineCompilerABI_CXX.bin: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/3.28.3/CMakeSystem.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/3.28.3/CompilerIdCXX/a.out: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/3.28.3/CompilerIdCXX/CMakeCXXCompilerId.cpp: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/cmake.check_cache: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/CMakeConfigureLog.yaml: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/CMakeDirectoryInformation.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/CMakeRuleHashes.txt: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/Makefile2: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/Makefile.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/my_clean.dir/build.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/my_clean.dir/cmake_clean.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/my_clean.dir/compiler_depend.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/my_clean.dir/compiler_depend.ts: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/my_clean.dir/DependInfo.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/my_clean.dir/progress.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/progress.marks: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/build.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/cmake_clean.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/compiler_depend.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/compiler_depend.ts: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/DependInfo.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/depend.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/flags.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/link.txt: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/progress.make: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/src/sparcle_calc/main.cpp.o: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/sparcle_calc.dir/src/sparcle_calc/main.cpp.o.d: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/CMakeFiles/TargetDirectories.txt: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/cmake_install.cmake: OK
/home/mmmm/Desktop/Bliviant/input/bling/build_cmake.sh: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/compile_commands.json: OK
/home/mmmm/Desktop/Bliviant/input/bling/build/Makefile: OK
/home/mmmm/Desktop/Bliviant/input/bling/clean_cmake.sh: OK
/home/mmmm/Desktop/Bliviant/input/bling/CMakeLists.txt: OK
/home/mmmm/Desktop/Bliviant/input/bling/diamonds.db: OK
/home/mmmm/Desktop/Bliviant/input/bling/src/sparcle_calc/main.cpp: OK
Restore complete: /home/mmmm/Desktop/Bliviant/output/bling_proof
INFO: Comparing original proof vs decrypted/revealed proof:
SUCCESS: Proofs match.
✔ ~/Desktop/Bliviant [main|✚ 6…3] 

```


## Configuration

Settings are defined in `shared/config.sh`.

| Setting | Default |
| --- | --- |
| `REPO_NAME` | `bling` |
| `PRIVKEY_PATH` | `~/.ssh/sshkfd1` |
| `RSA_BITS` | `16384` |
| `TAR_MTIME` | `UTC 2025-01-01` |
| `EXCLUDE_PATTERNS` | `.git build bin` |
| `ENABLE_TSA_TIMESTAMP` | `1` |

The recipient's public key must be available at `${PRIVKEY_PATH}.pub`. The private key is required to decrypt the package.

## Scripts

| Script | Purpose |
| --- | --- |
| `run_encrypt.sh` | Creates an encrypted proof package |
| `run_decrypt.sh` | Extracts, verifies, decrypts, and restores a package |
| `create/create_proof.sh` | Creates proof material |
| `reveal/reveal_proof.sh` | Verifies and reveals extracted proof material |
| `shared/config.sh` | Configuration |
| `shared/proof_verify.sh` | Proof comparison and verification |

## Security notes

- The TSA timestamp establishes that the manifest existed no later than the timestamped time. It does not establish when the source files were created.
- The configured TSA endpoint currently uses HTTP: `http://timestamp.digicert.com`.
- The temporary signing key does not authenticate the creator. Use an independently trusted key fingerprint when signer identity matters.
- File-list verification currently uses source paths and should not be relied on as portable verification of the restored directory.
- `RSA_BITS=16384` is unusually large and can make key generation slow.
- `shred` cannot guarantee secure deletion on all storage media and filesystems.

Review the implementation and test it in your target environment before relying on its output.
