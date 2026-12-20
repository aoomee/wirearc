"""Exercise the panel's real signal handler with an isolated SQLite database."""

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile

# Replace only the HTTP entry point. Omit the periodic writer so it cannot
# accidentally make a missing shutdown flush pass near a 30-second boundary.
FIXTURE = """package service

import (
    "os"
    "syscall"
    "wirearc/internal/database"
)

func SignalFixture() {
    n := database.NodePool{UUID:"audit", InstallID:"audit0000001", Name:"local", TrafficUp:70}
    if err := database.DB.Create(&n).Error; err != nil { panic(err) }
    globalHubPtr.Store(&TrafficHub{nodes: map[string]*NodeLiveState{
        n.InstallID: {NodeUUID:n.UUID, InstallID:n.InstallID, TotalTXBytes:90, Dirty:true},
    }})
    if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil { panic(err) }
    select {}
}
"""


def check_shutdown(work):
    root = Path(__file__).resolve().parents[1]
    main = root / "main.go"
    entry = "server.Start(templatesFS)"
    source = main.read_text()
    assert source.count(entry) == 1
    (work / "main.go").write_text(source.replace(entry, "service.SignalFixture()"))
    (work / "fixture.go").write_text(FIXTURE)
    replacements = {
        str(main): str(work / "main.go"),
        str(root / "internal/service/signal_fixture.go"): str(work / "fixture.go"),
    }
    overlay = work / "overlay.json"
    overlay.write_text(json.dumps({"Replace": replacements}))
    binary = work / "panel"
    subprocess.run(
        ["go", "build", "-overlay", overlay, "-o", binary, "."],
        cwd=root, check=True, env=dict(os.environ, PWD=str(root)),
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("WIREARC_")}
    subprocess.run([binary], cwd=work, env=env, check=True, timeout=20)
    with sqlite3.connect(work / "data/wirearc.db") as db:
        result = db.execute("SELECT traffic_up FROM node_pool WHERE uuid='audit'").fetchone()
    assert result == (90,), f"SIGTERM lost final counter, expected 90, got {result}"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check_shutdown(Path(directory))
