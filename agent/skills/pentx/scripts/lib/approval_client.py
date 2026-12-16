#!/usr/bin/env python3
"""HTTP client for the loopback pentx approval journal."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from approval_api import ApprovalAuthError, load_token


__all__ = ["ApprovalApiClient", "ApprovalApiError", "ApprovalAuthError"]


class ApprovalApiError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        status: Optional[int] = None,
        payload: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message)
        self.status = status
        self.payload = payload or {}


class ApprovalApiClient:
    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 10.0,
        token_path: Optional[Union[str, Path]] = None,
    ):
        self.base_url = str(base_url or "").rstrip("/")
        self.timeout = float(timeout)
        self.token_path = token_path
        if not self.base_url.startswith(("http://", "https://")):
            raise ValueError("approval API URL must start with http:// or https://")

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        token = load_token(self.token_path)
        body = None
        headers: Dict[str, str] = {
            "Authorization": f"Bearer {token}",
        }
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        request = Request(
            self.base_url + path,
            data=body,
            headers=headers,
            method=method,
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
        except HTTPError as exc:
            try:
                data = exc.read()
            finally:
                exc.close()
            try:
                parsed = json.loads(data) if data else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = {}
            message = (
                str(parsed.get("error", "")).strip()
                if isinstance(parsed, dict)
                else ""
            )
            message = message or f"approval API returned HTTP {exc.code}"
            if exc.code == 401:
                message = (
                    f"{message}; check token permissions or run: "
                    "pentx auth init --rotate"
                )
            raise ApprovalApiError(
                message,
                status=exc.code,
                payload=parsed if isinstance(parsed, dict) else {},
            ) from exc
        except URLError as exc:
            raise ApprovalApiError(f"approval API unavailable: {exc.reason}") from exc
        try:
            parsed = json.loads(raw) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApprovalApiError("approval API returned invalid JSON") from exc
        if not isinstance(parsed, dict):
            raise ApprovalApiError("approval API returned a non-object response")
        return parsed

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/health")

    def list(
        self,
        *,
        status: Optional[str] = None,
        mission_id: Optional[str] = None,
        kind: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        query: Dict[str, str] = {}
        if status:
            query["status"] = str(status)
        if mission_id:
            query["mission_id"] = str(mission_id)
        if kind:
            query["kind"] = str(kind)
        path = "/v1/approvals"
        if query:
            path += "?" + urlencode(query)
        payload = self._request("GET", path)
        rows = payload.get("approvals", [])
        return list(rows) if isinstance(rows, list) else []

    def get(self, approval_id: str) -> Dict[str, Any]:
        approval_id = quote(str(approval_id), safe="")
        payload = self._request("GET", f"/v1/approvals/{approval_id}")
        approval = payload.get("approval", {})
        return approval if isinstance(approval, dict) else {}

    def decide(
        self,
        approval_id: str,
        decision: str,
        *,
        reason: str = "",
        operator: Optional[str] = None,
    ) -> Dict[str, Any]:
        approval_id = quote(str(approval_id), safe="")
        body: Dict[str, Any] = {
            "decision": str(decision),
            "reason": str(reason or "")[:1000],
        }
        if operator:
            body["operator"] = str(operator)[:80]
        payload = self._request(
            "POST",
            f"/v1/approvals/{approval_id}/decision",
            body,
        )
        approval = payload.get("approval", {})
        return approval if isinstance(approval, dict) else {}

    def approve(
        self,
        approval_id: str,
        *,
        reason: str = "",
        operator: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self.decide(
            approval_id, "approve", reason=reason, operator=operator
        )

    def deny(
        self,
        approval_id: str,
        *,
        reason: str = "",
        operator: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self.decide(
            approval_id, "deny", reason=reason, operator=operator
        )

    def revoke(
        self,
        approval_id: str,
        *,
        reason: str = "",
        operator: Optional[str] = None,
    ) -> Dict[str, Any]:
        approval_id = quote(str(approval_id), safe="")
        body: Dict[str, Any] = {"reason": str(reason or "")[:1000]}
        if operator:
            body["operator"] = str(operator)[:80]
        payload = self._request(
            "POST",
            f"/v1/approvals/{approval_id}/revoke",
            body,
        )
        approval = payload.get("approval", {})
        return approval if isinstance(approval, dict) else {}
