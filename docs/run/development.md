# Development

| Folder | Content |
|---|---|
| `scanner/` | The image that runs every scan step. One function in `run.py` for each step |
| `server/` | API and worker, in Python with FastAPI and Postgres |
| `web/` | The page, in Next.js, exported as static files |
| `docs/` | This manual, in MkDocs |

```sh
./test.sh                                    # every test, in containers
cd web && npm install && npm run dev         # the page with live reload on port 8091
docker compose up -d --build                 # rebuild and restart
```

To read the manual while you write, run
`docker run --rm -it -p 8000:8000 -v "$PWD:/docs" squidfunk/mkdocs-material:9.8.3`. The running product serves it at
`/docs/`.

## Add a check

1. Write a function in `scanner/run.py` that returns `{"findings": [...]}`.
2. Add its name and limits to `STEPS` in `server/app/worker.py`.
3. Add its label to `STEPS` in `web/lib/api.ts`.

A finding needs `category`, `rule`, `severity`, `file`, `title` and `description`. Give it a `key` that does not contain a
line number, so it keeps its identity when code moves.

## About MkDocs

The manual uses Material for MkDocs, pinned to 9.8.3. Its authors
[only maintain it now](https://squidfunk.github.io/mkdocs-material/blog/2025/11/05/zensical/) and work on a successor, Zensical, which reads
the same files.
