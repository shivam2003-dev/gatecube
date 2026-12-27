"""Throwaway containers for hostile repository content."""
import io
import json
import tarfile
import time

import docker
import requests

from .config import SCAN_RUNTIME, SCANNER_IMAGE

LABEL = "gatecube.sandbox"
DB_VOLUME = "gatecube-db"
MAX_RESULT = 200 * 1024 * 1024
client = docker.from_env(timeout=120)


class StepError(Exception):
    pass


def volume(name):
    client.volumes.create(name, labels={LABEL: "1"})
    return name


def remove_volume(name):
    try:
        client.volumes.get(name).remove(force=True)
    except docker.errors.APIError:
        pass  # clean_up() retries at the next start


def clean_up():
    """Remove whatever a crashed worker left behind."""
    for c in client.containers.list(all=True, filters={"label": LABEL}):
        c.remove(force=True)
    for v in client.volumes.list(filters={"label": LABEL}):
        remove_volume(v.name)


def read_file(container, path):
    stream, stat = container.get_archive(path)
    if stat["size"] > MAX_RESULT:
        raise StepError("The scan result is too large")
    data = bytearray()
    for chunk in stream:
        data += chunk
        if len(data) > MAX_RESULT + 1_000_000:
            raise StepError("The scan result is too large")
    with tarfile.open(fileobj=io.BytesIO(bytes(data))) as tar:
        member = tar.next()
        if not member or not member.isreg():
            raise StepError("The scan result is not a regular file")
        return tar.extractfile(member).read()


def run_step(step, out, source=None, *, network=False, source_writable=False, db=None,
             env=None, memory="4g", cpus=2, timeout=1200, data=None):
    """Run one step and return its JSON result. Only clone and update get a network."""
    mounts = {out: {"bind": "/out", "mode": "rw"}}
    if source:
        mounts[source] = {"bind": "/src", "mode": "rw" if source_writable else "ro"}
    if db:
        mounts[DB_VOLUME] = {"bind": "/db", "mode": db}
    c = client.containers.create(
        SCANNER_IMAGE, [step], labels={LABEL: "1"}, volumes=mounts, environment=env or {}, runtime=SCAN_RUNTIME,
        network_mode="bridge" if network else "none", read_only=True, tmpfs={"/tmp": "size=2g,mode=1777"},
        cap_drop=["ALL"], security_opt=["no-new-privileges"], user="10001", pids_limit=512,
        mem_limit=memory, memswap_limit=memory, nano_cpus=cpus * 10**9, init=True,
        log_config=docker.types.LogConfig(type="json-file", config={"max-size": "5m", "max-file": "1"}))
    try:
        if data is not None:
            body, buffer = json.dumps(data).encode(), io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w") as tar:
                info = tarfile.TarInfo("input.json")
                info.size, info.mode = len(body), 0o444
                tar.addfile(info, io.BytesIO(body))
            c.put_archive("/out", buffer.getvalue())
        c.start()
        deadline = time.time() + timeout
        while True:
            try:
                code = c.wait(timeout=30)["StatusCode"]
                break
            except (requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError):
                if time.time() > deadline:
                    raise StepError(f"Stopped after {timeout // 60} minutes") from None
        if code == 0:
            return json.loads(read_file(c, "/out/result.json"))
        c.reload()
        if c.attrs["State"].get("OOMKilled") or code == 137:
            raise StepError(f"Ran out of memory (limit {memory})")
        try:
            message = read_file(c, "/out/error.txt").decode(errors="replace")
        except docker.errors.NotFound:
            message = c.logs(tail=20).decode(errors="replace")
        raise StepError(message[-1500:] or f"Exited with code {code}")
    finally:
        c.remove(force=True)
