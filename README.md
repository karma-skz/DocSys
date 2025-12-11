# DocSys - Distributed Document System

A collaborative document system with distributed storage, replication, and sentence-level editing.

## Components

- **Name Manager (NM)**: Directory service, ACL management, ticket-based authentication, health monitoring, load balancing
- **Storage Server (SS)**: File storage, sentence-level locking, checkpoints, streaming, replication
- **CLI Client**: Interactive shell and single-command modes with pretty-print or machine-friendly output

## Features

- User authentication (signup/login with password hashing)
- Hierarchical folder structure
- Fine-grained access control (read/write permissions)
- Access request/approval workflow  
- Sentence-level concurrent editing with locking
- Single-level undo
- Named checkpoints and revert
- File streaming with word-by-word pacing
- Automatic load balancing across storage servers
- Primary + replica replication for fault tolerance
- Health monitoring and automatic failover
- Prefix-based file search with caching
- Script execution (EXEC) with timeout

## Build

Requirements: `gcc` or `clang` (C11), `make`, `bash`

```bash
make -j
```

Produces: `build/nm`, `build/ss`, `build/cli`

---

## Quick Start

### Local Development (Single Machine)

**Using start scripts:**
```bash
# Start NM and SS (auto-detects your IP for remote access)
bash scripts/start.sh
# or
make start
```

**Manual start:**
```bash
# Terminal 1: Start NM
./build/nm

# Terminal 2: Start SS  
./build/ss

# Terminal 3: Use client
./build/cli --user alice
```

**Stop services:**
```bash
bash scripts/stop.sh
# or
make stop
```

---

## Running as Client

### Interactive Mode
```bash
# Start interactive shell
./build/cli --user yourname

# You'll see a prompt
yourname> SIGNUP
Set password: ****
Confirm password: ****

yourname> LOGIN
Password: ****

yourname> CREATE myfile.txt
yourname> WRITE myfile.txt 0
0 Hello world.
1 This is sentence two.
ETIRW

yourname> READ myfile.txt
yourname> exit
```

### Single Command Mode
```bash
./build/cli --user alice VIEW -al
./build/cli --user alice CREATE doc.txt
./build/cli --user alice INFO doc.txt
```

---

## Distributed Deployment

### Setup 1: NM + SS on Same Server, Clients on Different Machines

**On Server Machine (e.g., 192.168.1.100):**
```bash
# Get your IP
SERVER_IP=$(hostname -I | awk '{print $1}')
echo "Server IP: $SERVER_IP"

# Start services (script auto-detects IP)
bash scripts/start.sh

# Services will listen on:
# - NM: 0.0.0.0:9000 and 0.0.0.0:9001
# - SS: 0.0.0.0:9100
```

**On Client Machine:**
```bash
# Point to server's IP
export NM_HOST=192.168.1.100
export NM_PORT=9000

# Run client
./build/cli --user alice
alice> SIGNUP
alice> CREATE remote_file.txt
```

### Setup 2: Multiple Storage Servers on Same Machine

**Terminal 1: NM**
```bash
./build/nm
```

**Terminal 2: SS1 (Primary)**
```bash
./build/ss 9100
```

**Terminal 3: SS2 (Replica with replication)**
```bash
REPLICA_ADDR="127.0.0.1:9100" ./build/ss 9200
```

**Terminal 4: SS3 (Additional)**
```bash
./build/ss 9300
```

All SS instances auto-register with NM. NM distributes files across them using least-loaded algorithm.

### Setup 3: Storage Server on Different Machine

**On Machine 1 (NM + SS1):**
```bash
# Get IP
SERVER1_IP=$(hostname -I | awk '{print $1}')

# Start NM
./build/nm &

# Start SS1 with public IP
SS_PUBLIC_IP=$SERVER1_IP ./build/ss 9100 &
```

**On Machine 2 (SS2):**
```bash
# Get Machine 1's IP and this machine's IP
NM_IP="192.168.1.100"      # Machine 1
MY_IP=$(hostname -I | awk '{print $1}')

# Start SS2, pointing to Machine 1's NM
NM_HOST=$NM_IP NM_PORT=9000 SS_PUBLIC_IP=$MY_IP ./build/ss 9100
```

**On Client Machine:**
```bash
# Connect to NM on Machine 1
NM_HOST=192.168.1.100 ./build/cli --user alice
```

### Setup 4: Full Distributed (NM, 2 SS on different machines, clients anywhere)

**Machine A (NM): 10.0.0.10**
```bash
./build/nm
```

**Machine B (SS1): 10.0.0.20**
```bash
MY_IP="10.0.0.20"
NM_IP="10.0.0.10"

NM_HOST=$NM_IP NM_PORT=9000 SS_PUBLIC_IP=$MY_IP ./build/ss 9100
```

**Machine C (SS2): 10.0.0.30**
```bash
MY_IP="10.0.0.30"
NM_IP="10.0.0.10"

# With replication to SS1
NM_HOST=$NM_IP NM_PORT=9000 SS_PUBLIC_IP=$MY_IP REPLICA_ADDR="10.0.0.20:9100" ./build/ss 9200
```

**Client (any machine):**
```bash
NM_HOST=10.0.0.10 NM_PORT=9000 ./build/cli --user bob
```

---

## Environment Variables

### For CLI Client
| Variable | Default | Description |
|----------|---------|-------------|
| `NM_HOST` | `127.0.0.1` | Name Manager hostname/IP |
| `NM_PORT` | `9000` | Name Manager port |
| `CLI_PRETTY` | `1` | Pretty output (tables/colors). Set to `0` for machine-friendly |

### For Name Manager (NM)
| Variable | Default | Description |
|----------|---------|-------------|
| `SS_ADDR` | `10.42.0.1:9320` | Default primary SS address for new files |
| `REPLICA_ADDR` | _(none)_ | Default replica SS address |

**NM listens on:**
- Main protocol: Port specified as argument (default 9000)
- JSON API: Main port + 1 (e.g., 9001 for registration)

### For Storage Server (SS)
| Variable | Default | Description |
|----------|---------|-------------|
| `NM_HOST` | `127.0.0.1` | Name Manager hostname for registration |
| `NM_PORT` | `9000` | Name Manager port |
| `SS_PUBLIC_IP` | _(auto-detect)_ | Public IP to register with NM |
| `REPLICA_ADDR` | _(none)_ | Replica SS address for active replication |
| `SS_LEGACY_REPL` | `0` | Enable legacy SS-driven replication (0=off, 1=on) |

**SS port:** Specified as command-line argument (e.g., `./build/ss 9100`)

---

## Command Reference

All commands are case-insensitive. Most require login (except browsing commands).

### Authentication

**SIGNUP** - Create new user
```bash
./build/cli --user alice
alice> SIGNUP
Set password: ****
Confirm password: ****
```

**LOGIN** - Log in with password
```bash
alice> LOGIN
Password: ****
```

**VIEWUSERS** - List all users (admin only)
```bash
./build/cli --user admin VIEWUSERS
```

### Browsing (No Login Required)

**LIST** - Show all users
```bash
./build/cli --user bob LIST
```

**VIEW** `[-a] [-l]` - List files
- `-a`: Show all files (ignore ACLs)
- `-l`: Show detailed info (owner, word count, char count)
- `-al`: Combine flags
```bash
./build/cli --user bob VIEW
./build/cli --user bob VIEW -al
```

**SEARCH** `<prefix>` - Prefix search for files
```bash
./build/cli --user bob SEARCH report_
```

**CLIENTS** - Show connected clients
```bash
./build/cli --user bob CLIENTS
```

**SS** - List registered storage servers
```bash
./build/cli --user bob SS
```

**HEALTH** - Show SS health status
```bash
./build/cli --user bob HEALTH
```

**ERRORS** - Display error codes
```bash
./build/cli --user bob ERRORS
```

### Folder Operations

**CREATEFOLDER** `<path>` - Create folder (creates parents)
```bash
./build/cli --user alice CREATEFOLDER projects/2025/reports
```

**VIEWFOLDER** `<path>` `[-a] [-l] [-R]` - List folder contents
- `-R`: Recursive
```bash
./build/cli --user alice VIEWFOLDER projects -R
./build/cli --user alice VIEWFOLDER projects/2025 -al
```

**MOVE** `<file> <folder>` - Move file to folder
```bash
./build/cli --user alice MOVE report.txt projects/2025/
```

### File Operations

**CREATE** `<file>` - Create empty file
```bash
./build/cli --user alice CREATE document.txt
```

**READ** `<file>` - Read file content
```bash
./build/cli --user alice READ document.txt
```

**STREAM** `<file>` - Stream file word-by-word
```bash
./build/cli --user alice STREAM document.txt
```

**WRITE** `<file> <sentence_index>` - Write to file
```bash
# Interactive mode
alice> WRITE document.txt 0
0 First sentence.
1 Second sentence.
ETIRW

# Pipe mode
{
  echo "0 Hello world."
  echo "1 Goodbye world."
  echo "ETIRW"
} | ./build/cli --user alice WRITE document.txt 0
```

Note:
- Within a single WRITE session line, punctuation (. ! ?) is treated as normal text and does not split or stop processing. For example, the input line `0 hello hellooo. HI` will store the entire content in sentence 0 as `hello hellooo. HI`.
- To start a new sentence, submit another line targeting the next sentence index (e.g., `1 HI`). Appending a new sentence is only allowed if the previous sentence ends with a delimiter (. ! ?).

**UNDO** `<file>` - Undo last change
```bash
./build/cli --user alice UNDO document.txt
```

**INFO** `<file>` - Show file metadata
```bash
./build/cli --user alice INFO document.txt
```

**DELETE** `<file>` - Delete file
```bash
./build/cli --user alice DELETE document.txt
```

### Checkpoints

**CHECKPOINT** `<file> <tag>` - Create named checkpoint
```bash
./build/cli --user alice CHECKPOINT document.txt backup-v1
```

**LISTCHECKPOINTS** `<file>` - List checkpoints
```bash
./build/cli --user alice LISTCHECKPOINTS document.txt
```

**VIEWCHECKPOINT** `<file> <tag>` - View checkpoint content
```bash
./build/cli --user alice VIEWCHECKPOINT document.txt backup-v1
```

**REVERT** `<file> <tag>` - Restore from checkpoint
```bash
./build/cli --user alice REVERT document.txt backup-v1
```

### Access Control

**ADDACCESS** `-R|-W <file> <user>` - Grant access
- `-R`: Read-only
- `-W`: Read+Write
```bash
./build/cli --user alice ADDACCESS -R report.txt bob
./build/cli --user alice ADDACCESS -W project.txt carol
```

**REMACCESS** `<file> <user>` - Revoke access
```bash
./build/cli --user alice REMACCESS report.txt bob
```

**REQACCESS** `<file> -R|-W` - Request access
```bash
./build/cli --user bob REQACCESS alice_doc.txt -R
```

**VIEWREQUESTS** - View pending requests (owner)
```bash
./build/cli --user alice VIEWREQUESTS
```

**APPROVE** `<file> <user>` `[-R|-W]` - Approve request
```bash
./build/cli --user alice APPROVE report.txt bob -R
```

**DENY** `<file> <user>` - Deny request
```bash
./build/cli --user alice DENY report.txt bob
```

### Advanced

**EXEC** `<file>` - Execute file as shell script (dangerous)
```bash
./build/cli --user alice EXEC script.sh
```
*Note: Runs on NM host with 5s timeout. Use only in development.*

---

## Data Storage

### Name Manager (nm_data/)
- `nm_state.txt` - File directory, ACLs, folder structure
- `users.db` - User credentials (salt:hash)
- `requests/*.req` - Pending access requests

### Storage Server (ss_data/)
- `files/` - File content (`.txt`)
- `meta/` - File metadata
- `undo/` - Undo history
- `checkpoints/` - Named checkpoints

### Logs
- `run/nm.log` - NM activity
- `run/ss.log` (or `ss*.log`) - SS activity

*Note: `nm_data/`, `ss_data/`, and `run/` are gitignored*

---

## Architecture & Protocols

### Communication
- **NM Line Protocol**: Port 9000 (default) - LF-terminated commands
- **NM JSON API**: Port 9001 (default) - Length-prefixed JSON frames for SS/client registration
- **SS Line Protocol**: Configurable port (9100 default) - File operations

### Load Balancing
- When a client first connects, NM assigns 2 SS (primary + partner) using least-loaded algorithm
- Per-user mapping stored in NM: `user → {SS1, SS2}`
- Files created by that user go to their assigned SS pair

### Replication
1. Client writes to primary SS
2. SS commits locally and notifies NM
3. NM asynchronously pulls from primary, pushes to replica
4. No client blocking on replication

### Failover
- NM probes SS health every ~5s
- `LOOKUP` prefers primary if healthy, fails over to replica if down
- When SS re-registers, NM syncs missing/stale files

---

## Troubleshooting

**Connection refused:**
- Ensure services are running: `ps aux | grep build/`
- Check ports: `ss -tlnp | grep -E '(9000|9001|9100)'`
- Verify firewall allows connections (for remote access)

**"Password" prompt won't accept anything:**
- Existing users `alice` and `bob` in `nm_data/users.db` have unknown passwords
- Solution: Create new user with `SIGNUP` or clear data:
  ```bash
  make stop
  rm -rf nm_data/ ss_data/
  make start
  ```

**ERR unauthorized:**
- Run `LOGIN` first for most commands
- Or use `SIGNUP` to create account

**Stale state between runs:**
```bash
make stop
rm -rf nm_data/ ss_data/ run/
make start
```

**Remote client can't connect:**
- Verify `NM_HOST` and `NM_PORT` environment variables
- Check server's IP: `hostname -I`
- Ensure NM started with public IP detection (use `scripts/start.sh`)

**SS shows 127.0.0.1 in registry instead of public IP:**
```bash
# Restart SS with explicit public IP
SS_PUBLIC_IP=$(hostname -I | awk '{print $1}') ./build/ss 9100
```

**File operations return "ERR unauthorized" from SS:**
- The SS was likely restarted and doesn't have the file
- Files are tied to the SS they were created on
- Clear all data and start fresh if in development

---

## Security Notes

**EXEC Command**: Executes file content as shell script on NM host. Wrapped with 5s timeout but **dangerous**. Use only on unprivileged/dev machines.

**Password Storage**: Uses salted FNV-1a hash (demo-grade, not cryptographically strong).

**No TLS**: All communication is plaintext. Not suitable for untrusted networks.

---

## Examples

### Complete Workflow
```bash
# Start services
make start

# Create user
./build/cli --user alice
alice> SIGNUP
Set password: alice123
Confirm password: alice123

alice> LOGIN
Password: alice123

# Create folder structure
alice> CREATEFOLDER projects/reports

# Create and edit file
alice> CREATE projects/reports/q4.txt
alice> WRITE projects/reports/q4.txt 0
0 Q4 revenue increased by 15%.
1 Customer satisfaction improved.
ETIRW

# Create checkpoint
alice> CHECKPOINT projects/reports/q4.txt draft1

# Grant access to bob
alice> ADDACCESS -R projects/reports/q4.txt bob

# Bob reads it
alice> exit

./build/cli --user bob
bob> SIGNUP
bob> LOGIN  
bob> READ projects/reports/q4.txt

# Request write access
bob> REQACCESS projects/reports/q4.txt -W
bob> exit

# Alice approves
./build/cli --user alice
alice> LOGIN
alice> VIEWREQUESTS
alice> APPROVE projects/reports/q4.txt bob -W
```
