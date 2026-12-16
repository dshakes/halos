Output ../run.gif
# common.tape with a shorter window: vhs fixes the size before the first command, so it cannot be overridden after Source.
Set Shell "bash"
Set FontSize 15
Set Width 1500
Set Height 360
Set Padding 28
# Eclipse: the site palette (docs/src/styles/tokens.css)
Set Theme {"name":"Eclipse","background":"#0c0c10","foreground":"#f4f1ea","cursor":"#ffb547","selection":"#3a2410","black":"#18181e","red":"#ff7a7a","green":"#6ee7a8","yellow":"#f6c453","blue":"#8ea2ff","magenta":"#ff9d7a","cyan":"#ffd48a","white":"#e3ded4","brightBlack":"#8e897f","brightRed":"#ff9a9a","brightGreen":"#8ff0bd","brightYellow":"#ffd48a","brightBlue":"#aebcff","brightMagenta":"#ffb59a","brightCyan":"#ffe6a8","brightWhite":"#ffffff"}
Set FontFamily "Menlo"
Set TypingSpeed 35ms
Set WindowBar Colorful
Set BorderRadius 14
Hide
Type "export PATH=$PWD/../../bin:$PATH PS1='\[\e[38;2;246;196;83m\]acme\[\e[38;2;255;106;61m\] ❯ \[\e[0m\]' && cd ../../examples/acme-corp && clear"
Enter
Show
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
