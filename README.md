# Pasty

Pasty is a small, self-hosted paste service written in Go.

## Demo

![Pasty interface](pasty-demo.png)

## Features

- Text and image pastes
- Raw-only text links with optional filenames
- Light and dark themes
- SQLite storage
- Single-binary deployment with embedded templates and assets

## Run locally

```sh
go run . -db pastes.db
```

Open <http://127.0.0.1:8080>. Pasty listens on port `8080` by default.

Set `PORT` to use another port:

```sh
PORT=8090 go run . -db pastes.db
```

Then open <http://127.0.0.1:8090>.

## Test

```sh
go test ./...
```

## Data

Pasty stores paste content and metadata in the SQLite file passed through `-db`. Back up this file before replacing or removing an installation.
