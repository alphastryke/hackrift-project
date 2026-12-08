FROM python:3.12-slim

RUN useradd -m -u 1000 user
USER user
ENV PATH="/home/user/.local/bin:$PATH" \
    HF_HOME=/home/user/.cache/huggingface \
    WHISPER_MODEL=tiny

WORKDIR /home/user/app
COPY --chown=user requirements.txt requirements-audio.txt ./
RUN pip install --no-cache-dir -r requirements-audio.txt
COPY --chown=user app ./app
COPY --chown=user static ./static

EXPOSE 7860
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "7860"]
