Output ../run.gif
Source common.tape
Hide
Type "unalias -a 2>/dev/null; clear"
Enter
Show
Type "halo run --agent claude --permission plan --print-command 'fix the failing test'"
Sleep 300ms
Enter
Sleep 1800ms
Type "halo run --agent codex --permission plan --print-command 'fix the failing test'"
Sleep 300ms
Enter
Sleep 1800ms
Type "halo run --agent gemini --permission plan --print-command 'fix the failing test'"
Sleep 300ms
Enter
Sleep 1800ms
Type "halo run --agent cursor --permission plan --print-command 'fix the failing test'"
Sleep 300ms
Enter
Sleep 4s
