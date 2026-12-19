---
name: rabbitcontrol
description: Control and observe remote macOS/Windows desktops via RabbitControl CLI (`rcctl`) with live monitoring, human takeover, multi-session, isolated clipboard, and file transfer.
---

# RabbitControl Remote Desktop Skill (`rcctl`)

Use `rcctl` to observe and operate authorized remote macOS/Windows computers. All commands output structured JSON to `stdout` and use semantic exit codes.

## Golden Workflow

1. **Discover available targets**
   ```bash
   rcctl devices
   ```
2. **Connect (reuses existing session if already connected)**
   ```bash
   rcctl sessions
   rcctl connect <alias_or_device_id> --mode control
   rcctl status <sid> --wait-ready 10000
   ```
   - `connect` automatically starts the local `rcctl daemon` and opens the live WebCodecs monitoring page in the user's browser so the user can watch in real time, pause you, or take over keyboard/mouse at any moment.
   - Use `--mode observe` when the user only wants you to inspect the screen without modifying anything.
3. **Observe before acting**
   ```bash
   rcctl screenshot <sid>
   ```
   - Read the returned `observation.image_path` with your local image/file viewer tool.
   - Use the returned `observation.image_size` (`[width, height]`) coordinate space and always pass `--obs <observation_id>` to coordinate actions.
4. **Act efficiently (prefer `batch` for multi-step deterministic sequences)**
   - Single step:
     ```bash
     rcctl click <sid> --obs <obs_id> --x 420 --y 310 --observe-after
     rcctl type <sid> "hello 世界"
     rcctl hotkey <sid> META+L
     ```
   - Multi-step (1–8 deterministic steps in one round-trip, auto-captures post-action screenshot):
     ```bash
     cat <<'EOF' | rcctl batch <sid> --obs <obs_id> --stdin --observe-after
     [
       {"type": "click", "x": 300, "y": 52},
       {"type": "hotkey", "keys": ["META", "A"]},
       {"type": "type_text", "text": "https://example.com"},
       {"type": "key_press", "key": "ENTER"}
     ]
     EOF
     ```
   - Wait for UI change or stability:
     ```bash
     rcctl wait <sid> --obs <obs_id> --changed --timeout 5000
     rcctl wait <sid> --obs <obs_id> --stable --stable-ms 400 --timeout 5000
     ```
5. **Use native tools instead of clicking through menus when possible**
   - Remote clipboard (isolated from local user clipboard):
     ```bash
     rcctl clipboard get <sid>
     printf '%s' 'text to copy' | rcctl clipboard set <sid> --stdin
     ```
   - Remote file transfer:
     ```bash
     rcctl files ls <sid>
     rcctl files upload <sid> /local/file.txt /remote/dir
     rcctl files download <sid> /remote/fail.log /local/dir
     rcctl files status <sid> --task-id <id>
     ```
   - Multi-display:
     ```bash
     rcctl display <sid> --list
     rcctl display <sid> --select <display_id>
     ```
6. **Clean up when done**
   ```bash
   rcctl disconnect <sid>
   ```

## Mandatory Safety & Exit Code Rules

| Exit Code | Code | Required Agent Behavior |
|---|---|---|
| `10` | `HUMAN_PAUSED` | **STOP write operations immediately.** Tell the user you are paused and wait for them to click "恢复 Agent" in the live monitor. Never try to bypass pause. |
| `11` | `HUMAN_TAKEOVER` | **STOP write operations immediately.** The user is controlling keyboard/mouse. You may only call `status` or `screenshot` until the user clicks "交还 Agent". |
| `12` | `STALE_OBSERVATION` | Screen resized, display switched, or screenshot expired. Run `rcctl screenshot <sid>` and inspect the fresh image before retrying. |
| `13` | `AUTH_REQUIRED` | Ask the user to complete authorization or enter credentials in their local browser monitor or `rcctl setup`. **NEVER ask the user for passwords in chat.** |
| `14` | `TARGET_BUSY` | Target is currently controlled by another device. Ask the user for explicit confirmation before passing `--takeover`. |
| `15` | `SESSION_RECONNECTING` | Wait briefly and poll `rcctl status <sid> --wait-ready 10000`, then take a fresh `screenshot`. |

### Additional Hard Rules
- **Passwords**: NEVER ask the user to type system unlock or device passwords into chat or pass them on the command line. If the remote screen is locked (`host_locked: true`), run `rcctl unlock-request <sid>` and `rcctl status <sid> --wait-unlocked 25000` so the user enters the password privately in the browser monitor.
- **Side-effect safety**: If a command fails with `"side_effect_possible": true`, take a fresh `screenshot` to inspect the actual remote state before retrying—never blindly replay clicks or submissions.
- **Pass `--op <unique_id>`** on non-idempotent actions (like clicking "Submit" or "Delete") so retries cannot double-click.
