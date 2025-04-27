# AI-Driven Web Application Firewall (WAF)

A machine-learning Web Application Firewall. A reverse proxy scores every HTTP request with a Random Forest
classifier trained on the [CSIC 2010 HTTP dataset](https://www.kaggle.com/datasets/ispangler/csic-2010-web-application-attacks),
blocks the ones it flags, labels them (SQL injection, XSS, path traversal, command injection) and records
them for a live Flask dashboard.

![Architecture](docs/Architecture.png)

```
client ──► WAF proxy :8080 ──(allowed)──► demo backend :8000
               │
               └─(blocked)──► 403 page + SQLite + logs/attack.log ──► dashboard :5000
```

## Features

- **One feature extractor for training and serving.** `waf_scripts/features.py` turns a request
  (path + query + body) into 16 numeric features. The data loader and the proxy both call it, so the
  model sees identically computed inputs in both places.
- **Inspects every method and the body.** GET, POST, PUT, PATCH, DELETE, HEAD and OPTIONS, including
  request bodies up to 1 MB.
- **Training pipeline.** Bayesian hyperparameter search (scikit-optimize), SMOTE applied to the
  training split only, a held-out test set, a precision-recall curve and a SHAP feature-importance plot.
- **Fails closed.** If scoring a request errors, the request is blocked. The proxy refuses to start
  without a model, or with a model trained on a different feature set.
- **Dashboard.** Blocked counts (last 24h and all time), a 30-day trend, breakdowns by attack type
  and source IP, recent requests and the raw attack log. It refreshes every 10 seconds. Logged
  payloads are rendered as text, so a stored XSS payload can't run in the dashboard.

## Results

On a held-out 20% test split of CSIC 2010 (12,213 requests):

| Metric   | Value  |
|----------|--------|
| Accuracy | 0.9668 |
| ROC-AUC  | 0.9897 |
| F1       | 0.9592 |

`models/metrics.json` is rewritten every time you train.

## Project structure

```
├── Backend/
│   ├── backend.py          # demo app the WAF protects (:8000)
│   ├── allowed.html        # page the demo app serves
│   └── blocked.html        # 403 page the WAF serves
├── Dashboard/
│   ├── app.py              # Flask dashboard (:5000)
│   └── templates/
├── waf_scripts/
│   ├── config.py           # paths, ports, threshold (env-var overridable)
│   ├── features.py         # shared feature extraction + attack-type labelling
│   ├── data_loader.py      # raw CSIC CSV -> data/processed/*.csv
│   ├── train_model.py      # trains and saves models/waf_model.pkl
│   ├── database.py         # SQLite schema and writes
│   └── proxy.py            # the WAF reverse proxy (:8080)
├── tests/
├── data/                   # git-ignored: raw/, processed/, waf.db
├── models/                 # git-ignored: model, plots, metrics
└── logs/                   # git-ignored: access.log, attack.log
```

## Setup

Requires Python 3.11+.

```bash
git clone https://github.com/akshanthsaik/AI-Driven-Web-Application-Firewall-WAF.git
cd AI-Driven-Web-Application-Firewall-WAF
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

### 1. Get the data and train

Download the CSIC 2010 CSV and save it as `data/raw/csic_database.csv`. Then:

```bash
python -m waf_scripts.data_loader     # writes data/processed/
python -m waf_scripts.train_model     # writes models/ (use --n-iter 10 for a quicker run)
```

### 2. Run it (three terminals, from the repo root)

```bash
python Backend/backend.py             # demo app on :8000
python -m waf_scripts.proxy           # WAF on :8080
python -m Dashboard.app               # dashboard on http://127.0.0.1:5000/dashboard
```

Run everything from the repo root with `python -m` as shown above, so the `waf_scripts` imports resolve.

### 3. Try it

```bash
curl -i "http://127.0.0.1:8080/tienda1/index.jsp"                                    # 200, allowed
curl -i "http://127.0.0.1:8080/tienda1/publico/anadir.jsp?id=2'%20OR%20'1'='1"       # 403, SQL injection
curl -i "http://127.0.0.1:8080/search?q=%3Cscript%3Ealert(1)%3C/script%3E"           # 403, XSS
curl -i -X POST -d "login=admin'--&pwd=x" "http://127.0.0.1:8080/tienda1/publico/autenticar.jsp"  # 403
```

## Configuration

Set these environment variables before starting the proxy:

| Variable             | Default                 | Meaning                                   |
|----------------------|-------------------------|-------------------------------------------|
| `WAF_THRESHOLD`      | `0.5`                   | Block when attack probability ≥ this      |
| `WAF_UPSTREAM`       | `http://127.0.0.1:8000` | App the WAF forwards allowed traffic to   |
| `WAF_HOST`/`WAF_PORT`| `127.0.0.1` / `8080`    | Where the WAF listens                     |
| `WAF_DB_PATH`        | `data/waf.db`           | SQLite file shared with the dashboard     |
| `WAF_MAX_BODY_BYTES` | `1048576`               | Larger request bodies get a 413           |

To let specific paths skip inspection, add them to `ALLOWLIST_PATHS` in `waf_scripts/config.py`.
To change the detection patterns, edit the regexes in `waf_scripts/features.py`, then rerun the data
loader and retrain, because the patterns are also model features.

## Tests

```bash
python -m pytest
```

## Limitations

The model was trained on a single dataset: CSIC 2010 traffic to one e-commerce app. It learns what
*that* app's normal traffic looks like, so on a different app it will produce false positives until
you retrain it on that app's traffic. Treat this as a research and learning project, not a
production WAF.
