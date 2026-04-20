# Stegomalware Detection Toolkit

A browser-based, Dockerised toolkit for detecting **stegomalware** hidden inside digital images (JPEG / PNG).

**Author:** Nawal Ebnetaib Mohammed  
**Module:** COMP1682 — Undergraduate Dissertation, University of Greenwich  
**Repository:** https://github.com/nawal-1/steganography

---

## What it does

Upload a JPEG or PNG image and the toolkit runs it through four detection pipelines, producing a human-readable report with findings, rationale, and literature citations.

| Pipeline | What it checks |
|---|---|
| **Identity & Type** | SHA-256 hash + magic bytes to verify file type |
| **Static** | Entropy, EXIF sanity, LIEF chunk walk, strings scan, Binwalk, chi-square LSB |
| **Dynamic** | VirusTotal hash lookup (optional — requires free API key) |
| **Combined** | All three merged into a single verdict |

Reports are exported as **JSON**, **CSV**, and **PDF**. Nothing leaves your machine without explicit consent.

---

## Quickstart

**Prerequisites:** Docker 24+ and `docker compose`

```bash
git clone https://github.com/nawal-1/steganography.git
cd steganography
cp .env.example .env       # add your VT_API_KEY if you have one
make build
make up                    # runs at http://localhost:8000
```

Open http://localhost:8000 in your browser and drag and drop an image to scan.

```bash
make down                  # stop the container
```

---

## VirusTotal (optional)

The dynamic pipeline is off by default. To enable it, add your free API key to `.env`:

```bash
echo 'VT_API_KEY=your_key_here' >> .env
make down && make up
```

By default only the **SHA-256 hash** is sent to VirusTotal. Full-file upload requires explicit consent via the UI checkbox. Results are cached locally in SQLite — repeat scans never re-hit the API. Free tier rate limits (4 req/min, 500 req/day) are handled automatically.

---

## Make targets

| Command | Description |
|---|---|
| `make build` | Build the Docker image |
| `make up` | Start the container on port 8000 |
| `make down` | Stop the container |
| `make logs` | Tail container logs |
| `make shell` | Open a shell inside the container |
| `make test` | Run the test suite |
| `make benchmark` | Run the full benchmark (1,500 benign + 200 embedded images) |
| `make clean` | Remove container + dangling images |
| `make venv` | Create a local Python 3.11 venv |
| `make local` | Run locally with uvicorn on port 8765 |

---

## Tests

```bash
make test
# or locally:
.venv/bin/pytest backend/tests -v
```

---

## Benchmark

```bash
make benchmark
```

Runs all images through all four pipelines and outputs results to `benchmark_results/`:

- `results.csv`
- `detection_rate_by_pipeline.png`
- `detection_rate_by_technique.png`
- `ttfs_histogram.png`

**Targets:** ≥80% detection rate on the embedded test set · <10s median time-to-first-signal

---

## Project structure

```
steganography/
├── backend/
│   ├── app/
│   │   ├── main.py              # FastAPI entry point
│   │   ├── pipelines/           # identity, static, dynamic, combined
│   │   ├── models/              # Finding and Report models
│   │   ├── routes/              # scan, report, health endpoints
│   │   └── utils/               # export (JSON/CSV/PDF), cache
│   └── tests/
├── frontend/                    # Vanilla JS + HTML + CSS
├── datasets/
│   ├── benign/                  # 1,500 ALASKA2 cover images
│   ├── embedded/                # 200 stego images (4 techniques × 50)
│   └── payloads/                # Inert placeholder payloads
├── scripts/                     # Dataset builder + benchmark runner
├── docker/
├── Dockerfile
├── docker-compose.yml
└── Makefile
```

---

## Datasets

- **`datasets/benign/`** — 1,500 JPEGs from the [ALASKA2 Kaggle competition](https://www.kaggle.com/c/alaska2-image-steganalysis). Read-only.
- **`datasets/embedded/`** — 200 stego images generated with four techniques: `lsb_stegano`, `exif_embed`, `appended_zip`, `png_custom_chunk`. Ground truth in `ground_truth.csv`.
- **`datasets/payloads/`** — Inert placeholder text and a harmless zip. Never replace with real malware.

This is a defensive, educational tool. No live malware is handled.

---

## Tech stack

- **Backend:** Python 3.11, FastAPI, Uvicorn
- **Detection:** LIEF, Binwalk, python-magic, Pillow, piexif, reportlab
- **Frontend:** Vanilla JavaScript, HTML, CSS
- **Infrastructure:** Docker, docker compose, GNU Make

---

## Licence

Coursework project — University of Greenwich. All rights reserved to the author.
