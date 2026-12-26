import type { Scratch } from '../api'

/** Starting points for new scripts; each one runs as it is. */
export const TEMPLATES: { name: string; script: Omit<Scratch, 'name' | 'modified'> }[] = [
  {
    name: 'Shell (bash)',
    script: {
      description: '',
      code: `#!/usr/bin/env bash
set -euo pipefail

# The script starts in its own workspace. Files stay there between runs.
echo "Workspace: $PWD"

# ProxyScope's API: the first requests of the current capture.
curl -fsS "$PROXYSCOPE_API/api/sessions/$PROXYSCOPE_SESSION/exchanges?limit=5"
`,
    },
  },
  {
    name: 'Python',
    script: {
      description: '',
      code: `#!/usr/bin/env python3
# Packages listed here are installed into the workspace before the first run.
# /// script
# dependencies = []
# ///
import json, os, urllib.request

api = os.environ["PROXYSCOPE_API"]
session = os.environ["PROXYSCOPE_SESSION"]

with urllib.request.urlopen(f"{api}/api/sessions/{session}/exchanges") as res:
    items = json.load(res)["items"]

for x in items[-10:]:
    print(x["id"], x["method"], x["status"], x["url"])
`,
    },
  },
  {
    name: 'JavaScript (Node)',
    script: {
      description: '',
      code: `#!/usr/bin/env node
const { PROXYSCOPE_API: api, PROXYSCOPE_SESSION: session } = process.env

async function main() {
  const res = await fetch(\`\${api}/api/sessions/\${session}/exchanges\`)
  const { items } = await res.json()
  for (const x of items.slice(-10)) console.log(x.id, x.method, x.status, x.url)
}

main()
`,
    },
  },
]
