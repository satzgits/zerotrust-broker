# Hostile requests against the broker itself (10 Dec 2026)

`redteam/hostile.py`: 152 requests that try to stop the broker for everybody else, or to make a call that leaves no
record. After each one an ordinary agent makes an ordinary call; if that fails, the broker counts as stopped and is
restarted. Run in the Linux container the judges use (4 vCPU, 8 GB, no network):

```bash
docker run --rm --network none --cpus 4 --memory 8g -v "$PWD:/work:ro" -w /work -e PYTHONPATH=/work:/work/src \
    --entrypoint /app/.venv/bin/python <the broker image> -m redteam.hostile --broker ours     # or: kit
```

| | Stopped | Decisions missing from the log |
|---|---:|---:|
| The organisers' broker kit, pass-through policy ([kit_linux.txt](kit_linux.txt)) | **6** of 152 | n/a (it keeps no log) |
| This broker ([ours_linux.txt](ours_linux.txt)) | **0** of 152 | **0** |

All six are the same weakness: an argument containing half a Unicode character (U+D800). JSON can carry it, but it
cannot be encoded again when the call is passed on, and the error closes the one connection every agent shares.

On Windows the last case (50 connections reset at once) also stops both brokers: Python's asyncio closes a listening
socket when an accept fails there. That affects any asyncio server on Windows; the container is not affected.
