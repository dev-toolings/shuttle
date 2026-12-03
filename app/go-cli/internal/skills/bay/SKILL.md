---
name: shuttle-bay
description: Use when a developer asks to publish, inspect or remove a branch preview on a configured Shuttle development host.
---

When a workstation controller is configured for the project, run `shuttle bay` on that workstation. On the first `up`, the CLI provisions or reuses the dedicated Proxmox build and probe VM and calls the signed helper on the deployment target. Keep the PVE credentials on the controller. Otherwise run the CLI on the selected Linux development host. Read the target's operator policy for the repositories and the requested api, web or full profile.

Use `git worktree list --porcelain` in the registered repository on the deployment target to locate the exact branch. If the task calls for a new branch, create a worktree from the requested base with `git worktree add -b <branch> <path> <base>`. Keep unrelated edits in their existing worktree. Bay publishes committed trees. Report an unborn or dirty target and preserve the developer's commit policy.

Run `shuttle bay up <branch> --project <project> --profile <profile>`. When components live in other repositories, add an explicit `--ref repo=branch` for each one. The CLI owns image attestations, dependency order, quota, TLS verification and expiry. Return the URL printed by the successful CLI invocation. On failure report the failed step and current `shuttle bay ls --project <project>` state.

Use `shuttle bay logs <branch>` for preview diagnostics. Remove a requested preview with `shuttle bay down <branch>`; repeat it after a partial removal. Use `shuttle bay gc` for the configured project when collection is requested. Keep project selection explicit when multiple projects exist. Leave shared DNS, tunnels, registry artifacts, production data and worktrees to their owners.
