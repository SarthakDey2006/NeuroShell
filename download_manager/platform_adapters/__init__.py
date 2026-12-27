"""Platform adapter factory for OS package managers with honest unsupported fallback."""

from __future__ import annotations

import os
import platform
from typing import Callable

from download_manager.platform_adapters.base import (
    PackageManagerAdapter,
    ResolveFn,
    RunFn,
    UnsupportedPackageManagerAdapter,
    WhichFn,
)
from download_manager.platform_adapters.linux import LINUX_MANAGER_ORDER, LinuxPackageManagerAdapter
from download_manager.platform_adapters.windows import WindowsWingetAdapter


def get_package_adapter(
    os_name: str | None = None,
    *,
    manager: str | None = None,
    project_root: str | os.PathLike[str] | None = None,
    is_admin_fn: Callable[[], bool] | None = None,
    geteuid_fn: Callable[[], int] | None = None,
    which_fn: WhichFn | None = None,
    resolve_fn: ResolveFn | None = None,
    run_fn: RunFn | None = None,
) -> PackageManagerAdapter:
    """Select the appropriate package manager adapter for the OS, or return an unsupported adapter."""
    detected = (os_name if os_name is not None else platform.system() or "").strip()
    os_cf = detected.casefold()
    req_mgr = manager.strip().casefold() if isinstance(manager, str) and manager.strip() else None

    if os_cf == "windows":
        if req_mgr is None or req_mgr == "winget":
            return WindowsWingetAdapter(
                project_root=project_root,
                is_admin_fn=is_admin_fn,
                which_fn=which_fn,
                resolve_fn=resolve_fn,
                run_fn=run_fn,
            )
        return UnsupportedPackageManagerAdapter(os_name="Windows", manager_name=req_mgr)

    if os_cf == "linux":
        if req_mgr is None or req_mgr in LINUX_MANAGER_ORDER:
            return LinuxPackageManagerAdapter(
                manager=req_mgr,
                project_root=project_root,
                geteuid_fn=geteuid_fn,
                which_fn=which_fn,
                resolve_fn=resolve_fn,
                run_fn=run_fn,
            )
        return UnsupportedPackageManagerAdapter(os_name="Linux", manager_name=req_mgr)

    return UnsupportedPackageManagerAdapter(
        os_name=detected or "unknown",
        manager_name=req_mgr or "none",
    )


__all__ = [
    "LinuxPackageManagerAdapter",
    "PackageManagerAdapter",
    "UnsupportedPackageManagerAdapter",
    "WindowsWingetAdapter",
    "get_package_adapter",
]
