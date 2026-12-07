# CryptoArena 🛡️⚔️

A live **Red Team vs Blue Team** arena for cryptography. The Blue Team encrypts a message; the Red Team sees only the ciphertext, identifies the algorithm with a machine-learning model, then attacks it live.

![Live Arena - Caesar cracked](docs/02_arena_caesar_cracked.png)
![Live Arena - AES-GCM holds](docs/03_arena_aes_holds.png)

## Features
- **Live Arena**: Caesar, Vigenère, Rail Fence, Playfair, AES (GCM/CBC/ECB), RSA-OAEP, SHA-256, Base64
- **ML Cipher Detective**: ~99% accuracy over 9 classes, 25 statistical features (IoC, entropy, n-grams)
- **ECB Leak Lab**, **Tamper Lab** (bit-flipping), **Password Lab**, **Data Scanner**, **Benchmark**
- **Honest results**: ciphertext under 25 letters is flagged "low confidence" instead of a claimed break
- 41 automated tests

## Run locally
```bash
pip install -r requirements.txt
python server.py        # http://127.0.0.1:8000
python -m pytest -q     # 41 tests
```

## Run with Docker
```bash
docker build -t cryptoarena .
docker run -p 7860:7860 cryptoarena
```

## Deploy
Render: connect the repo, it reads `render.yaml`. Hugging Face Spaces: create a Docker Space and push this repo (port 7860).

Built with Python, FastAPI, scikit-learn, cryptography and vanilla JS. Educational project; results on short or unusual ciphertext are heuristic.
