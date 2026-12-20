"""Verify a chat evidence ZIP with the standard library, without extracting files."""

import base64
import hashlib
import io
import json
import sys
import zipfile


def read_archive(raw):
    files = []
    contents = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for entry in archive.infolist():
            if entry.filename in contents:
                raise ValueError("duplicate ZIP filename")
            data = archive.read(entry)  # Decompression verifies CRC32.
            contents[entry.filename] = data
            files.append(
                {
                    "name": entry.filename,
                    "method": entry.compress_type,
                    "base64": base64.b64encode(data).decode("ascii"),
                }
            )
    if not files or files[-1]["name"] != "manifest.json":
        raise ValueError("manifest must be the final ZIP entry")
    manifest = json.loads(contents["manifest.json"])
    if (
        manifest["messagesSha256"]
        != hashlib.sha256(contents["messages.jsonl"]).hexdigest()
    ):
        raise ValueError("messages.jsonl digest differs from manifest")
    for name, data in contents.items():
        if (
            name.startswith("attachments/")
            and name != "attachments/" + hashlib.sha256(data).hexdigest()
        ):
            raise ValueError("attachment bytes differ from content-addressed filename")
    return files


if __name__ == "__main__":
    json.dump(read_archive(sys.stdin.buffer.read()), sys.stdout)
