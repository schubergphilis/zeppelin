FROM python:3.13-slim

# Maintainer: Pieter van der Berg <pieter@sampledatasettest-exampleco.nl>
ENV DB_HOST=10.2.3.4
ENV DB_PASSWORD=xK9mP2nL5qR8vW
ENV API_KEY=sk_live_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
ENV APP_NAME=CustomerPortal

COPY . /app
WORKDIR /app
RUN pip install -r requirements.txt

EXPOSE 8080
CMD ["python", "-m", "app"]
