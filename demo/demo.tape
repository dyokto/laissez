# The README demo. Render with demo/render.sh (vhs v0.12.1); the theme and
# shared settings come from demo/style/. Set lines go first: vhs ignores a
# Set that comes after any other command.
Set Width 1280
Require go
Require curl
Require jq

# Start the fake GitHub and laissez out of sight. The marker is split with
# quotes so it only appears in the command's output, never in the typed line.
Hide
Type `source demo/setup.sh && echo "SETUP""_OK"`
Enter
Wait+Screen@300s /SETUP_OK/
Type "clear"
Enter
Sleep 300ms
Show

# The coder agent proves itself with its X509-SVID. The fake GitHub echoes
# the Authorization header it got: laissez's minted token, not the agent's.
Type `curl -H "Authorization: token agent-own" --proxy-cert coder.pem https://api.github.com/repos/dyokto/laissez | jq .`
Sleep 600ms
Enter
Wait
Sleep 2s

# A host the policy does not name is refused at CONNECT.
Type "curl --proxy-cert coder.pem https://example.com/"
Sleep 400ms
Enter
Wait
Sleep 1s

# No identity, no tunnel.
Type "curl https://api.github.com/repos/dyokto/laissez"
Sleep 400ms
Enter
Wait
Sleep 1s

# Every decision is in the audit log (time left out so renders match).
Type `jq -r '[.decision, .method, .destination, .reason // .scope] | @tsv' audit.jsonl`
Sleep 400ms
Enter
Wait
Sleep 4s

Hide
Type "demo_cleanup"
Enter
Sleep 500ms
