# Configuration

Settings live in `.env`. Run `docker compose up -d` after a change.

| Name | Meaning | Default |
|---|---|---|
| `ADMIN_PASSWORD` | Password of the web page | Created by `setup.sh` |
| `SECRET_KEY` | Signs sessions and encrypts the GitHub key. If you lose it, connect GitHub again | Created by `setup.sh` |
| `PUBLIC_URL` | Address people use. Use `https` when it is not on your own machine | `http://localhost:8090` |
| `OPENROUTER_KEY` | Key of the AI provider | Empty, AI is off |
| `AI_MODEL` | Name of the model | Empty |
| `AI_BASE_URL` | Any service with the OpenAI chat completions format, also your own | OpenRouter |
| `AI_MAX_USD` | Highest cost of one AI scan | See `.env.example` |
| `PACKAGE_CHECKS` | Whose package names may be sent to deps.dev: `public`, `all`, `off` | `public` |
| `MAX_REPO_MB` | Larger repositories are not scanned | See `.env.example` |

`.env.example` explains the rest.

## What leaves your machine

| To | What | Switch off |
|---|---|---|
| GitHub | Requests for your repositories | |
| Vulnerability and malware databases | Downloads only | |
| Image registries | Names of images in your files | |
| deps.dev | Names of direct packages, public repositories only by default | `PACKAGE_CHECKS=off` |
| AI provider | Source code, only when you start an AI scan, ask for a repair or rule, or switch AI on for a repository | Leave `OPENROUTER_KEY` empty |

## Back up

Everything is in the Postgres database. Keep the `.env` file too, or the GitHub key in the backup cannot be read.

```sh
docker compose exec -T postgres pg_dump -U gatecube gatecube > gatecube.sql
```
