# Proof of Concept for Privacy-Preserving e-ID

> [!WARNING]
> This repository has been archived. It is read-only and no longer maintained.

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.23694674.svg)](https://doi.org/10.5281/zenodo.23694674)

This repository contains three Proof-of-Concepts (PoC) on
how to implement privacy-preserving algorithms with
electronic identities.
It is funded by the IP-ICT 101.292 Innolink Grant on
**Secure and Privacy-Preserving Credentials
for E-ID**.
You can find more information in the
[MS2 report](https://github.com/eid-privacy/zkp-reports/releases/download/latest/eid-privacy-MS2.pdf).

The first PoC is created using the
[docknetwork/crypto](https://github.com/docknetwork/crypto)
library and is written in Rust.
It uses Bulletproofs and BBS signatures to create the
various proofs for the PoC.

The second PoC uses [noir-lang](https://github.com/noir-lang/noir)
to work on a fixed-size credential.
The Barretenberg backend implements a
[UltraHONK](https://rknhr-uec.github.io/aztec-protocol-spec/protocol-specs/cryptography/proving-system/overview)
proof which is optimized for blockchains, but still
fast enough for our goals.

The third PoC uses noir-lang on Android with [MoPro](https://github.com/zkmopro/mopro).
You can find the code in the [zkp-android](https://github.com/eid-privacy/zkp-android)
repository.
The benchmark results are in the table below.

The follow-up work, proving an unmodified SWIYU SD-JWT with a Spartan prover
over the Tom-256 curve, is in
[spartan-backend](https://github.com/eid-privacy/spartan-backend).
Its results are in the
[final report](https://github.com/eid-privacy/zkp-reports/releases/download/latest/eid-privacy-MS4.pdf).

# Implemented Proofs

According to our grant, we proposed to implement the following 4
types of proofs on the noir and docknetwork backend.
It is to be noted that each circuit is measures only one proof and
does not include the others.
For example, the circuit c05 only includes the age verification, and
does not verify the issuer signature.

- WP3 (c03) - holder binding: proving that the holder can create a signature
  on the challenge sent by the verifier, which can be verified by the
  public key stored in the credential
- WP4 (c04) - issuer signature: proving that the holder has access to a
  credential which has been signed by a publicly known public key
- WP5 (c05) - age verification: proving that the credential of the
  holder has an `birthdate` field with a date 18 years or more in
  the past
- WP6 (c06) - non-revocation: proving that the credential of the
  holder has an `id` field which has a corresponding `0` bit set
  in the revocation list signed by a publicly known key
- c09 - the concatenation of all of the proofs above to create an age
  proof, including holder binding and non-revocation.

In addition to these proofs for our half-project report, we added the
following two circuits for the noir backend only:

- d10 - a full Swiyu JWT age proof, with issuer and holder binding, but
  excluding the non-revocation
- d11 - a modified proof for the SICPA identity backend, showing the
  possibility to easily adapt to other systems

For more details, please have a look at our [REPORT].

# Summary of Runtimes

## MacBook Pro Apple M2 Max

Here is a summary of how long the proofs and verifications take
on a MacBook Pro Apple M2 Max from 2023.
All times are in seconds.

| Docknetwork test         | setup [s] | create_proof [s] | verify [s] | proof_size [B] |
| ------------------------ | --------- | ---------------- | ---------- | -------------- |
| c03_proof_holder         | 0.197     | 6.622            | 7.921      | 186429         |
| c04_proof_credential     | 0.158     | 0.031            | 0.052      | 570            |
| c05_proof_predicate      | 0.238     | 0.036            | 0.060      | 538            |
| c05_proof_predicate_age  | 0.238     | 0.369            | 0.115      | 1952           |
| c06_proof_non_revocation | 0.160     | 0.037            | 0.098      | 760            |
| c09_proof_full           | 0.172     | 7.125            | 8.515      | 189141         |

<!-- NOIR_STATS_START -->
<!-- regenerate with: python noir/scripts/update-readme-stats.py -->

| Noir test            | acir  | circuit | create_vk [s] | create_proof [s] | verify [s] | proof_size [B] |
| -------------------- | ----- | ------- | ------------- | ---------------- | ---------- | -------------- |
| c03_holder_binding   | 2108  | 74682   | 0.25          | 0.72             | 0.01       | 14656          |
| c04_issuer_signature | 535   | 89039   | 0.38          | 0.88             | 0.01       | 14656          |
| c05_age_verification | 285   | 3227    | 0.02          | 0.10             | 0.01       | 14656          |
| c06_non_revocation   | 1011  | 86305   | 0.37          | 0.85             | 0.01       | 14656          |
| c09_full_proof       | 3211  | 242000  | 0.81          | 1.71             | 0.01       | 14656          |
| d10_swiyu_jwt        | 92811 | 453007  | 1.55          | 3.10             | 0.01       | 14656          |
| d11_sicpa_backend    | 79719 | 439405  | 1.49          | 2.97             | 0.01       | 14656          |
| d12_patrick          | 95370 | 456527  | 1.56          | 2.97             | 0.01       | 14656          |

<!-- NOIR_STATS_END -->

## Galaxy A54 5G

Here's the benchmarking for the **proof generation** on a Galaxy A54 5G. All times are in seconds.

| Noir test            | Average of 100 runs [s] | Best [s] | Worst [s] |
| -------------------- | ----------------------- | -------- | --------- |
| c03_holder_binding   | 1.975                   | 1.841    | 2.176     |
| c04_issuer_signature | 2.428                   | 2.073    | 2.821     |
| c05_age_verification | 0.314                   | 0.258    | 0.381     |
| c06_non_revocation   | 2.645                   | 2.109    | 3.016     |
| c09_full_proof       | 6.483                   | 5.643    | 6.940     |
| d10_swiyu_jwt        | 18.419                  | 16.154   | 21.013    |

# Future Work

For the second half of our grant, we will work together with
our partners to get feedback on these PoCs.
If they validate the approach, we will work on improving the
proving system from Noir to tilt the balance away from
long proving time to longer verification time.

# Running the Examples with DevBox

You can follow the instructions for the [Noir Prover](noir/README.md)
or the [Docknetwork Prover](docknetwork/README.md).
TLDR:

- [Install devbox](https://www.jetify.com/docs/devbox/installing-devbox)
- Run `devbox run noir-all` and `devbox run dock-all` to run
  the examples on your machine

# Running the Examples with Docker

Alternatively, you can use our pre-built Docker image using the Make targets from the root of this repository:

1. To build the image run:

```bash
make build
```

2. To clean the docker image run:

```bash
make clean-image
```

3. To run all docknetwork tests:

```bash
make dock-all
```

4. To run all noir tests:

```bash
make noir-all
```

5. To run all tests:

```bash
make all
```

6. To clean all build artifacts:

```bash
make clean
```

7. To clean only noir build artifacts:

```bash
make noir-clean
```

8. To spawn an interactive shell inside the container:

```bash
make debug-shell
```

# Running the Verifier and Prover as Separate Services with Docker Compose

We also provide a way to run the prover and verifier as separate services using Docker Compose.

1. To start the services run:

```bash
docker-compose up
```

2. To stop the services run:

```bash
docker-compose down
```

You can call the prover service at `http://localhost:8000/prove` with a POST request containing the `circuit` as form data to generate a proof and verify it with the verifier service. (Available circuits: `c03_holder_binding`, `c04_issuer_signature`, `c05_age_verification`, `c06_non_revocation`, `c09_full_proof`).
The endpoint also takes an optional `scheme` parameter to specify the proving scheme to use (e.g., `ultra_honk`, `plonk`, etc.). If not provided, it will use the default scheme specified in the environment variable `DEFAULT_SCHEME`.

For example:

```bash
curl -X POST http://localhost:8000/prove -H "Content-Type: application/x-www-form-urlencoded" -d "circuit=c05_age_verification"
```

You can also directly call the verifier service at `http://localhost:8080/verify` with a POST request containing the `proof`, `vk`, and `public_inputs` as form data to verify a proof. The endpoint also takes an optional `scheme` parameter to specify the proving scheme used for the proof. If not provided, it will use the default scheme specified in the environment variable `DEFAULT_SCHEME`.

For example:

```bash
curl -X POST http://localhost:8080/verify -F "proof=@path/to/proof" -F "vk=@path/to/vk" -F "public_inputs=@path/to/public_inputs"
```

You can run time testing on the prover and verifier services by running:

```bash
make test-remote
```

The results will be stored in `noir/stats_remote_proof_times.csv`.

# Development

If you develop some of these circuits, please add the following git-hook
to your installation:

```bash
git config core.hooksPath .githooks
```

# How to cite

Archived on Zenodo: [10.5281/zenodo.23694674](https://doi.org/10.5281/zenodo.23694674) (this DOI always resolves to the latest version).
GitHub's "Cite this repository" button gives APA and BibTeX, from [CITATION.cff](CITATION.cff).

# CHANGELOG

- 2026/09/02

- Added d12_patrick after a discussion with Patrick Amrein

- 2026/05

- Adding d11_sicpa_backend for integration in new backend
- Added android mobile benchmarks from [zkp-android](https://github.com/eid-privacy/zkp-android)

- 2026/04

Added a d10_swiyu_jwt circuit with a full testing of a minimally modified
Swiyu JWT credential: to create the signature for the holder binding,
the device public key in the credential had to be updated, which needed
an update of the issuer signature, which needed an update of the issuer
identity...

- 2026/01/13

Patrick Amrein from Ubique suggested to use `--release` in the `cargo test`
for the docknetwork simulations.
This improved complete proving times for docknetwork by a factor of 15!
Now it is faster in all aspects than noir, which makes more sense.
