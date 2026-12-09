FROM python:3.12-slim

# Hugging Face Spaces run the container as user 1000.
RUN useradd -m -u 1000 user
USER user
ENV PATH="/home/user/.local/bin:$PATH" \
    HF_HOME=/home/user/.cache/huggingface \
    WHISPER_MODEL=base \
    PYTHONUNBUFFERED=1

# Created by the app user, so the database and salt file can be written next to the app.
RUN mkdir -p /home/user/app
WORKDIR /home/user/app

COPY --chown=user requirements.txt requirements-audio.txt ./
# Python 3.12 has onnxruntime wheels, so faster-whisper installs normally here
# (python -m app.install_audio is only needed on newer Python versions).
RUN pip install --no-cache-dir -r requirements-audio.txt faster-whisper

# Download the speech model at build time, so the first recording doesn't wait for it.
RUN python -c "from faster_whisper import WhisperModel; WhisperModel('${WHISPER_MODEL}', device='cpu', compute_type='int8')"

COPY --chown=user app ./app
COPY --chown=user static ./static

EXPOSE 7860
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "7860", "--no-access-log"]
