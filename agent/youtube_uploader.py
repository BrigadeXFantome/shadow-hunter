#!/usr/bin/env python3
"""Upload a video to YouTube with explicit dependencies and private credentials."""
import argparse
import os
import sys
import tempfile
from pathlib import Path

SCOPES = ["https://www.googleapis.com/auth/youtube.upload"]


def config_dir():
    return Path(os.environ.get("PENTX_YT_CONFIG_DIR", "~/.config/termux-yt")).expanduser()


def secrets_path():
    return config_dir() / "client_secrets.json"


def credentials_path():
    return config_dir() / "credentials.json"


def _google_imports():
    try:
        from google.auth.transport.requests import Request
        from google.oauth2.credentials import Credentials
        from google_auth_oauthlib.flow import InstalledAppFlow
        from googleapiclient.discovery import build
        from googleapiclient.http import MediaFileUpload
    except ImportError as exc:
        raise RuntimeError(
            "Missing Google API dependencies; install google-api-python-client, "
            "google-auth-oauthlib and google-auth-httplib2 in this environment"
        ) from exc
    return Request, Credentials, InstalledAppFlow, build, MediaFileUpload


def _atomic_write_private(path, content):
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    fd, temporary = tempfile.mkstemp(dir=parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def load_credentials():
    Request, Credentials, InstalledAppFlow, _, _ = _google_imports()
    creds_path = credentials_path()
    secrets = secrets_path()
    creds = None

    if creds_path.is_file():
        try:
            creds = Credentials.from_authorized_user_file(str(creds_path), SCOPES)
        except Exception as exc:
            print(f"Error loading credentials: {exc}. Re-authenticating...")

    if creds and not creds.valid:
        if creds.expired and creds.refresh_token:
            print("Refreshing access token...")
            try:
                creds.refresh(Request())
            except Exception as exc:
                print(f"Refresh failed: {exc}. Need full login.")
                creds = None

    if not creds:
        if not secrets.is_file():
            raise RuntimeError(
                f"'{secrets}' not found. Create a Google Cloud OAuth Desktop client "
                f"for YouTube Data API v3 and save its JSON there (mode 0600)."
            )
        print("Starting authentication flow...")
        flow = InstalledAppFlow.from_client_secrets_file(str(secrets), SCOPES)
        creds = flow.run_local_server(port=8080, prompt="consent", open_browser=False)

    _atomic_write_private(creds_path, creds.to_json())
    print(f"Credentials successfully saved to {creds_path}")
    return creds


def upload_video(video_path, title, description, tags=None, privacy="private"):
    path = Path(video_path).expanduser()
    if not path.is_file():
        raise ValueError(f"Video file not found: {path}")
    if privacy not in {"private", "unlisted", "public"}:
        raise ValueError(f"Unsupported privacy value: {privacy}")

    _, _, _, build, MediaFileUpload = _google_imports()
    creds = load_credentials()
    youtube = build("youtube", "v3", credentials=creds)

    body = {
        "snippet": {
            "title": title,
            "description": description,
            "tags": tags or [],
            "categoryId": "28",
        },
        "status": {
            "privacyStatus": privacy,
            "selfDeclaredMadeForKids": False,
        },
    }

    print(f"Uploading '{path}' to YouTube...")
    media = MediaFileUpload(str(path), chunksize=-1, resumable=True)
    request = youtube.videos().insert(part="snippet,status", body=body, media_body=media)

    response = None
    while response is None:
        status, response = request.next_chunk()
        if status:
            print(f"Uploaded {int(status.progress() * 100)}%...")

    video_id = response.get("id")
    print("Upload succeeded.")
    print(f"Video ID: {video_id}")
    print(f"URL: https://youtu.be/{video_id}")
    return video_id


def check_environment():
    try:
        _google_imports()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"config directory: {config_dir()}")
    print(f"client secrets present: {secrets_path().is_file()}")
    print(f"credentials present: {credentials_path().is_file()}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("video_path", nargs="?")
    parser.add_argument("title", nargs="?")
    parser.add_argument("description", nargs="?", default="Termux tutorial video")
    parser.add_argument("tags", nargs="?", default="")
    parser.add_argument(
        "--privacy",
        choices=["private", "unlisted", "public"],
        default="private",
    )
    parser.add_argument("--check", action="store_true", help="Check dependencies and config paths")
    args = parser.parse_args(argv)

    if args.check:
        return check_environment()
    if not args.video_path or not args.title:
        parser.error("video_path and title are required unless --check is used")
    tags = [tag.strip() for tag in args.tags.split(",") if tag.strip()]
    try:
        upload_video(args.video_path, args.title, args.description, tags, args.privacy)
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
