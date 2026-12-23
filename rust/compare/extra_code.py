"""Programs written for the lines of lib/unmask.py, "programs in other languages", that the generator does not reach, and for its
limits: long texts, deep nesting, long lists, characters that Python and Rust could class differently. Text only: judged, never run."""
import base64


def sq(t):
    return "'" + t.replace("'", "'\\''") + "'"


def here(name, code):
    return "%s <<'EOF'\n%s\nEOF" % (name, code)


BAD = "git reset --hard"
RUN = "os.system(\"echo one\\n" + BAD + "\")"
PIPED = ["import os\nos.system('echo one\\n%s\x00')" % BAD, "import os\nos.system('echo \x00')\n" + RUN, "import os\n\x00 " + RUN, "import os\nx = '\x1c\x85\u2028'.split()\n" + RUN]

CODE = [
    # quotes that never close: after three, no more is looked for
    here("perl", "x ' y\n" * 5 + 'system("echo one\\n%s");' % BAD), here("perl", 'x " y\n' * 5 + "system('echo one\n%s');" % BAD), here("ruby", "a 'b\n" * 3 + "system \"a\\nb\""),
    here("php", "it's\n" * 4 + 'exec("a\\nb");'), here("python3 -", "'''a\n" * 1 + RUN), here("python3 -", "x = '''a\n\"\"\"b\n" + RUN + "\n'''"), here("python3 -", ('"""a\\\n' * 5) + RUN),
    here("perl", "x ' y\n" + "\\' z\n" * 4 + "system(\"echo one\\n%s\");" % BAD), here("ruby", 'x " y\n' + '\\" z\n' * 4 + "system 'echo one\n%s'" % BAD), here("python3 -", "'''a\n" + "\\'''b\n" * 4 + RUN), here("python3 -", '"""a\n' + '\\"""b\n' * 2 + RUN),
    here("perl", "q(x) . q!a\n" + "\\! q!b\n" * 4 + "system(\"a\\nb\");"), here("php", "x ` y\n" + "\\` z\n" * 5 + "exec(\"a\\nb\");"),
    # marks of perl
    here("perl", "s<a><b>; system(\"a\\n%s\");" % BAD), here("perl", "q => 1; y => 2; system(q<a\n%s>);" % BAD), here("perl", "m<a>; y<a><b>; tr<a><b>; qr<a>; system(\"a\\nb\")"),
    here("perl", "system(q|a\n%s|);" % BAD), here("perl", "tr|a|b|; s|a|b|; m|a\\|b|; system(qq|a\\n%s |);" % BAD), here("perl", "system(qq|a\\n%s" % BAD), here("perl", "system(qx|a\\"), here("perl", "system(q(a\n(b)\n\\)c));"),
    here("perl", "system(q(a\n(b)"), here("perl", "system(q(a\\"), here("perl", "tr/a/b; system(\"a\\nb\")"), here("perl", "s/a; system(\"a\\nb\")"), here("perl", "$x{q}; $x->q(a); system(qw,a b,);"),
    here("ruby", "system(%q(a\nb))\nsystem(%Q[a\\nb])\nx = 5 %q(a)\nsystem(%z)\nsystem(%"), here("ruby", "%r{a'b}\n%r/a'b/\nsystem \"a\\nb\""), here("ruby", "x / 2 / 'a'\nputs /a'b/\nsystem \"a\\nb\""),
    # deeper than 60, and just not
] + [here("python3 -", "import os\nos.system(%s\"a\\nb\"%s)" % ("(" * n, ")" * n)) for n in (20, 57, 58, 59, 60, 61, 70, 400)] + [
    here("node", "execSync(%s\"a\\nb\"%s)" % ("[" * n, "]" * n)) for n in (57, 58, 59, 60, 61)] + [
    here("python3 -", "import os\nx = %s\"a\\nb\"%s\nos.system(x)" % ("f(" * n, ")" * n)) for n in (58, 59, 60, 61)] + [
    # long lists
    here("python3 -", "import subprocess\nsubprocess.run(['bash', '-c', 'a\\nb'%s])" % (", 'x'" * n)) for n in (996, 997, 998, 999, 1200)] + [
    here("python3 -", "import os\na = ['x'%s]\na += ['y', 'z']\na.append('a\\nb')\nos.system('\\n'.join(a))" % (", 'x'" * n)) for n in (995, 996, 997, 998, 999)] + [
    here("python3 -", "import os\nos.system('a\\n'.join('%s'.split()))" % ("x " * n)) for n in (999, 1000, 1001)] + [
    here("php", "exec(implode(\"\\n\", array('a'%s)));" % (", 'x'" * n)) for n in (998, 999, 1000, 1001)] + [
    # a variable given many values: 40 are looked at
    here("python3 -", "import os\n" + "".join("c = 'echo %d\\nls'\n%s" % (k, "x = f'{c}'\n" if k == at else "") for k in range(60)) + "os.system(x)\nos.system(c)") for at in (0, 5, 18, 19, 20, 21, 22, 59)] + [
    # a grown value, and one too long to keep
    here("python3 -", "import os\nc = 'a\\n'\nc += '%s'\nc += 'ls'\nos.system(c)" % ("x" * n)) for n in (8187, 8188, 8189, 8190, 8191, 8192)] + [
    here("python3 -", "import os\nc = '%s'\nd = c%s\nos.system('a\\n' + d)" % ("x" * 8000, " + c" * n)) for n in (30, 31, 32, 33)] + [
    # the marks are in the text already
    here("python3 -", "import subprocess\nsubprocess.run('bash', input='END_OF_INPUT\\nEND_OF_INPUT__\\n%s\\n')" % BAD), here("python3 -", "import subprocess\nsubprocess.run(['bash', '-s'], input='''END_OF_INPUT_\n%s''')" % BAD),
    here("python3 -", "import os\nos.system('END_OF_COMMAND\\nEND_OF_COMMAND_ it\\'s\\n%s')" % BAD), here("python3 -", "import os\nos.system('echo it\\'s END_OF_COMMAND___x\\n%s')" % BAD),
    # numbers in .format
    here("python3 -", "import os\nos.system('echo {\u00b2}\\n%s'.format('a'))" % BAD), here("python3 -", "import os\nos.system('echo {\u0661} {\u0660}{1}\\n%s'.format('a', 'b'))" % BAD),
    here("python3 -", "import os\nos.system('echo {0001} {001} {1000} {} {} {}\\n%s'.format('a', 'b'))" % BAD), here("python3 -", "import os\nos.system('{a.b}{a!r:>3}{{{a}}}{ a}{\\n%s'.format(a='b', a='c'))" % BAD),
    here("python3 -", "import os\nos.system('%%(a)s %%<a>s %%(a %%-5.2f %%05d %%z %%%% %%\u0663d %%s\\n%s' %% ('a', 'b', 'c', 'd'))" % BAD), here("python3 -", "import os\nos.system('a\\n%s'.format)" % BAD),
    here("python3 -", "import os\nos.system(('{}' * 3 + '\\n%s').format(1))" % BAD),
    # names of characters that are letters to one and not to the other
    here("python3 -", "import os\n\u00b2x = 1; x\u00b2 = 'a\\nb'; \u0663a = 2; \u0301c = 3; _\u0301 = 4\nos.system(x\u00b2)"), here("node", "$\u00e9 = 'a\\nb'; execSync($\u00e9); execSync(`${$\u00e9}\n${\u00e9.a}`)"),
    here("python3 -", "import os\nos.system(f'echo {x\u0301}\\n{\u00b2}\\n{a.\u00e9}\\n{a.}\\n{.a}')"), here("perl", "$\u00e9::b = \"a\\nb\"; system($\u00e9::b); system(\"$\u00e9 ${\u00e9} $\u00b2 ${\u00b2}\\nx\")"),
    # HOME
    here("python3 -", "import os\nos.system('ls ' + os.environ['HOME'] + '\\nls')\nos.system('a\\n' + os.environ.get('HOME', '/root') + '/x')"), here("python3 -", "import os\nh = os.path.expanduser('~')\nos.system(f'ls {h}\\nls')"),
    here("python3 -", "import os\nos.system('a\\n' + f(aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, HOME))"), here("python3 -", "import os\nos.system('a\\n' + f(XHOME) + f(HOMEX) + Path.home() + os.homedir)"),
    here("ruby", "system(\"ls #{Dir.home}\\nls #{ENV['HOME']}/x\")"), here("node", "execSync(`ls ${os.homedir()}\nls ${process.env.HOME}`)"), here("perl", "system(\"ls $ENV{HOME}/x\\nls $ENV{'HOME'} $ENV{\\\"HOME\\\"} $ENV{HOME'}\"); system($ENV{HOME} . \"\\na\"); system($ENV{X} . \"\\na\")"),
    here("php", "system(\"ls $HOME ${HOME} {$HOME} {$a} {$a->b} $MYENV ${MYENV}\\nls\");"),
    # another name for node's calls
    here("node", "('child_process'); execSync('a\\nb'); require"), here("node", "require('child_process')"), "node -e " + sq("('child_process') = 1; (await require"), "node -e " + sq("from 'child_process' require("), "node -e " + sq("'child_process'"),
    "node -e " + sq("('child_process', execSync('a\\nb'), require"), "node -e " + sq("('child_process', execSync('a\\nb'), await, require"), here("node", "a = (require)('child_process'); a.exec('a\\nb')"), here("node", "const a = await (await import('child_process'));\na.exec('a\\nb')"),
    here("node", "const {\n  exec: go,\n  spawn,\n  execFile: x\n} = require('child_process')\ngo('a\\nb'); spawn('bash', ['-c', 'a\\nb']); x('bash', ['-c', 'a\\nb'])"), here("node", "import {\n exec as go,\n spawn as\n} from 'child_process'\ngo('a\\nb')"),
    here("node", "import a, * as b from 'child_process'\na.exec('a\\nb'); b.exec('c\\nd')"), here("node", "} { from 'child_process'; exec('a\\nb')"), here("node", "\n".join(["x"] * 70) + " from 'child_process'"), here("node", "a, " * 70 + "b = require('child_process'); b.exec('a\\nb')"),
    here("node", "const go = require('util').promisify(require('child_process').exec); go('a\\nb')"), here("node", "const go = util.promisify(require('child_process').x); go('a\\nb')"), here("node", "const go = promisify(cp.exec); const cp = require('child_process'); const f = promisify(cp.exec); f('a\\nb'); go('c\\nd')"),
    here("node", "const go = promisify(x, y); const h = cp.exec\n  .bind(cp); h('a\\nb')"), here("node", "const go = require('child_process').exec; go('a\\nb')"), here("node", "x('child_process').y('a\\nb'); require('child_process', 2).exec('a\\nb')"),
    here("node", "require('node:child_process').exec('a\\nb'); (0, require('child_process').exec)('a\\nb')"), here("node", "String.raw`a\\nb`; execSync(String.raw`a\nb\\x`); execSync(x`a\nb`)"), here("node", "execSync(`a ${`b ${c} \\` '}'`} \n ${{a: '}'}} ${\"}\"} \\${x}`); execSync(`a ${b"),
    # imports of python
    "python3 -c " + sq("import subprocess as sp; sp.run('a\\nb', shell=True)"), "python3 -c " + sq("from os import system as s; s('a\\nb')"), "python3 -c " + sq("from os import system as s; s('a\\nb')\n"), "python3 -c " + sq("import os as o\no.system('a\\nb');"),
    here("python3 -", "from os import (system as s, popen,\n  'x', 5, as)\ns('a\\nb'); popen('c\\nd')"), here("python3 -", "from os.path import x; from os import *; system('a\\nb'); from . import os; from os system; from\n"), here("python3 -", "from os import (system as s"), here("python3 -", "import os as\nos.system('a\\nb')"),
    here("python3 -", "import os as o, subprocess as s, * as t, [1, 2] as u\no.system('a\\nb'); s.call('c\\nd', shell=True)"), here("python3 -", "x = 1 if y else import os\nif x: import os as o\no.system('a\\nb')"), here("python3 -", "go = os.system\ngo('a\\nb')\ngo = 5\ngo('c\\nd')\nh = os.system\n  .x\nr: Callable = os.popen\nr('e\\nf')"),
    # the shapes of a call
    here("python3 -", "import os\nos.execv('/bin/sh', ['sh', '-c', 'a\\nb'])\nos.execve(p, ['sh', '-c', 'a\\nb'], e)\nos.execv('a\\nb')\nos.execvp('a\\nb', shell= False)\nos.execlp('sh', 'sh', '-c', 'a\\nb')\nos.execl('sh')\nos.execl(x, 'y')"),
    here("python3 -", "import os\nos.spawnl(os.P_WAIT)\nos.spawnv(os.P_WAIT, 'sh', ['sh', '-c', 'a\\nb'])\nos.spawnlp(os.P_WAIT, 'sh', 'sh', '-c', 'a\\nb')\nos.spawnvp(mode=1, file='x', args=['sh', '-c', 'a\\nb'])\nos.posix_spawn('sh', ['sh', '-c', 'a\\nb'], {})"),
    here("python3 -", "import subprocess\nsubprocess.run()\nsubprocess.run(shell=True)\nsubprocess.run(cmd='a\\nb')\nsubprocess.run(x=5)\nsubprocess.run([])\nsubprocess.run([], shell=True)\nsubprocess.run([['a\\nb']], shell=True)\nsubprocess.run(['a\\nb', 'c'], shell=True)\nsubprocess.run([x, 'a\\nb'], shell=True)"),
    here("python3 -", "import subprocess\nsubprocess.run(['bash', '-c', 'a\\nb', x, 'c'])\nsubprocess.run(['bash', '-c', x, 'a\\nb'])\nsubprocess.run(['/bin/zsh', '-c', 'a\\nb', x])\nsubprocess.run(['ls', 'a', 'a\\nb', x])\nsubprocess.run(['bash', '', 'a\\nb', '$HOME/x$HOME', '$HOME'])"),
    here("python3 -", "import subprocess\nsubprocess.run('bash', input=x)\nsubprocess.run('bash -s', input='a')\nsubprocess.run('bash\\nls', input='a')\nsubprocess.run('bash', input=b'')\nsubprocess.run(x, input='a')\nsubprocess.run('bash', input = 'a' + x)"),
    here("node", "spawn('a\\nb', {shell:true}); spawn('a', ['b\\nc'], {shell: true}); spawn('a', [x, ['z'], 'b'], {'shell':true}); spawn(x, ['b\\nc'], {shell:null}); spawn('a', ['b\\nc'], {shell :0}); spawn('a', ['b'], {\"shell\": false}); execFile('a\\nb')"),
    here("node", "spawn(x || 'a\\nb' || ['c', 'd\\ne'], ['-c', 'x\\ny']); execSync('sh', {input: 'a\\nb'}); execSync('sh', {input : `a ${x}`}); execSync(x ? 'a\\nb' : 'c\\nd')"),
    here("ruby", "system({'A' => 'b'}, \"a\\nb\")\nsystem({'A' => 'b'})\nsystem {'a'}\nsystem \"a\\nb\", x\nsystem \"a\\nb\", 'c', x\nIO.popen(['sh', '-c', \"a\\nb\"], 'r')\nIO.popen(\"a\\nb\", 'r')\nOpen3.capture2('sh', stdin_data: \"a\\nb\")\nsystem x if y\nsystem \"a\\nb\" if y\nexec"),
    here("ruby", "system \"a\\nb\",\n  \"c\",\n\n  x\nsystem 'a',"), here("ruby", "c = \"a\\nb\" if x\nsystem c\nd = x ? \"a\\nb\" : 'c'\nsystem(d)\ne = ['sh', '-c',\n \"a\\nb\"]\nsystem(*e)\n%w(a b).each { |f| system \"#{f}\\n#{$g} #{@h}\" }"),
    here("ruby", "f << \"a\"\nf = 'a'\nf << \"\\nb\" << 'c'\nsystem(f)\ng = ['a']\ng << 'b'\ng.push(\"c\\nd\")\nsystem(g.join)\nsystem(g.join(\"\\n\"))\nsystem(g.join(x))\nsystem(g.x)"),
    here("perl", "my @a = ('sh', '-c', \"a\\nb\"); system(@a); push(@a, 'x'); push @a, 'y'; system(@a); system {$a[0]} @a; exec \"a\\nb\" or die; exec(\"sh\", \"-c\", \"c\\nd\") || die; system('a', undef);"),
    here("perl", "foreach my $c (\"a\\nb\", 'c', x) { system($c); } for (\"d\\ne\") { system($_) } foreach my $d qw(a b) { system \"$d\\nx\" } push(\"f\\ng\", 1); append('x'); for my $e in (1) {}"),
    here("perl", "CORE::GLOBAL::system(\"a\\nb\"); &CORE::exec(\"a\\nb\"); X->system(\"a\\nb\"); x::exec(\"a\\nb\"); sub system { } $system(\"a\\nb\"); @{exec} (\"a\\nb\"); $x . system(\"a\\nb\")"),
    here("perl", "system(join(\"\\n\", 'a', 'b')); system(join(\"\\n\", ['a', 'b'])); system(join(\"\\n\")); system(join($x, 'a')); system(sprintf(\"%s\\n%d\", 'a', 5)); system(join(\"\\n\", x, y)); system(join(\"\\n\", ['a'], 'b'))"),
    here("perl", "$h->{q}; $x = \"a\\nb\"; $y = $x->z; system($y); system($x->[0]); system($x[0]); system($x(1)); system($x{a}); system(\"$x[0]\\n@a\"); system(\"\\$x\\n\\@a \\e \\q \\101 \\x{41} \\x41 \\N\")"),
    here("php", "$a = array('a', \"b\\nc\"); exec(implode(' ', $a)); exec(implode($a)); $c = 'a'; $c .= \"\\nb\"; exec($c); foreach (array(\"a\\nb\") as $d) { exec($d); } $o->exec(\"a\\nb\"); $o::exec(\"a\\nb\"); exec(sprintf(\"%s\\n\", $x)); exec(\"\\e\\v\\f\\$ \\q \\u{41} \\\nx\");"),
    # here-documents of the program
    here("ruby", "system(<<A)\na\nb\nA\nsystem(<<-A, <<~'B')\na\n  A\nc \\n\n  B\nsystem(<<~`C`)\nx\ny\nC\nx <<5\ny << z"), here("ruby", "system(<<A)\na\nb"), here("ruby", "system(<<A"), here("ruby", "x = <<\"A\nsystem \"a\\nb\""), here("ruby", "system(<<\"A\")\nA\nsystem(<<A)\nA"),
    here("perl", "system(<<A . <<\"B\"); x\na\nA\nb$c\nB\nsystem(\"c\\nd\");"), here("perl", "system(<<~ A); system(<<'A);"), here("perl", "print <<`A`;\na\nb\nA"), here("php", "exec(<<<A\na\nb\nA);\nexec(<<<'A'\nc\nd\n  A;\nexec(<<< \"A\"\ne\nAx\nA5\nA\n);"), here("php", "exec(<<A\na\nA); exec(<<<`A`\nb\nA);"),
    # notes
    here("node", "/* a ' b */ execSync('a\\nb') // it's\n/* never '\n/* more\nexecSync('c\\nd')"), here("php", "/* a ' b */ exec(\"a\\nb\"); # it's\n#[A'] x\n// it's\n/* never\nexec(\"c\\nd\");"), here("ruby", "=begin\nit's\n=ending\n=end\nsystem \"a\\nb\"\n=beginx\n =begin\n__END__\nsystem \"c\\nd\""),
    here("perl", "=pod\nit's\n=cutter\n=cut\nsystem(\"a\\nb\");\n $#a; $# ;\n__DATA__\nsystem(\"c\\nd\");"), here("perl", "=pod\nsystem(\"a\\nb\")"), here("ruby", "=begin\nsystem(\"a\\nb\")"), here("perl", "=A\nsystem(\"a\\nb\")\n__END_\n__DATA__x"),
    here("python3 -", "import os\nos.system('a' \\\n  '\\nb')\nos.system('a\\\n\\nb') # it's\nos.system('''a\\\nb''')"),
    # escapes
    here("python3 -", "import os\nos.system('\\x4 \\x41 \\u41 \\u0041 \\U00000041 \\U00110000 \\UFFFFFFFF \\u{41} \\x{41} \\8 \\08 \\777 \\0 \\e \\a\\b\\f\\v\\r\\t \\\\ \\` \\$ \\\" \\\n x\\\r\ny')"),
    here("node", "execSync('\\x4 \\x41 \\u{} \\u{41} \\u{1234567} \\u{110000} \\x{41} \\u{41 \\e\\E \\z \\\\ \\\r\n\\\ny\\n')"), here("ruby", "system(\"\\x4 \\u{41} \\e[0m \\M \\s \\1012\\n\")\nsystem('a\\nb \\\\ \\' \\x41\nc')"),
    here("perl", "system('a\\nb \\\\ \\' \\x41 \\\r\nc'); system(\"\\\r\nx\\\ny\");"), here("python3 -", "import os\nos.system(rb'a\\nb' f'{{}}}}{x}{{' F\"{x!r:{y}}\" fr'\\{x}\\n' uf'x' '\\n')"),
    # how a program is given
    "python3 -c", "python3 -c ''", "python3 -Bc" + sq(RUN), "python3 -W ignore -c" + sq(RUN) + " -c x", "python3 -Wignore -c " + sq("import os\n" + RUN), "python3 --version -c " + sq("import os\n" + RUN), "python3 -X", "python3 -m x -c " + sq(RUN), "python3 -mx", "python3 -5c " + sq(RUN),
    "node -e " + sq("execSync('a\\nb')") + " -e " + sq("execSync('c\\nd')"), "node --eval", "node --print=" + sq("execSync('a\\nb')"), "node --run " + sq("execSync('a\\nb')"), "node -pe " + sq("execSync('a\\nb')"), "node -r x -r y -e " + sq("execSync('a\\nb')"), "node -e " + sq("execSync('a\\nb')") + " file.js", "node file.js -e x",
    "node /dev/stdin <<'E'\nexecSync('a\\nb')\nE", "ruby -rx -I y -C z -e " + sq("system \"a\\nb\""), "ruby -r x -e " + sq("system \"a\\nb\""), "ruby --eval " + sq("system \"a\\nb\""), "perl -M -e " + sq("system \"a\\nb\""), "perl -i.bak -ne " + sq("system \"a\\nb\""), "perl -0777 -e " + sq("system \"a\\nb\""),
    "perl -lE" + sq("system \"a\\nb\""), "php -r" + sq("system(\"a\\nb\");"), "php -d a -f b -r " + sq("system(\"a\\nb\");"), "php --run=" + sq("system(\"a\\nb\");"), "php -- x", "python3 -", "python3 < x", "python3 <<< " + sq("import os\n" + RUN), "nodemon -e " + sq("execSync('a\\nb')"), "python3 $X", "python3 -c $X",
    "python3 -c \"$(cat <<'E'\nimport os\n" + RUN + "\nE\n)\"", "PERL5OPT=x perl -e " + sq("system \"a\\nb\""), "perl -e " + sq("system \"a\\nPERL5OPT=x perl -e 1\""), "echo " + base64.b64encode(b"PERL5OPT=x perl -e 1").decode() + " | base64 -d | sh; perl -e " + sq("system \"a\\nb\""),
    # where the commands go
    "python3 - <<'A' | sh\nimport os\n" + RUN + "\nA", "cat <<A; python3 -c " + sq(RUN) + "\nx\nA", "python3 - <<'A' > f; cat <<B\nimport os\n" + RUN + "\nA\nb\nB", "python3 - <<'A' && cat <<B && ls\nimport os\n" + RUN + "\nA\nb\nB\necho x", "python3 - <<'A'\nimport os\n" + RUN, "python3 - <<'A'\nimport os\nos.system('it\\'s\\nb')",
    "echo \"$(python3 -c " + sq("import os\n" + RUN) + ")\" $(python3 -c " + sq("import os\n" + RUN) + ")", "diff <(python3 -c " + sq("import os\n" + RUN) + ") x", "python3 - 3<<'A' <<'B'\nx\nA\nimport os\n" + RUN + "\nB", "sudo A=1 CLAUDE_X=2 python3 -c " + sq("import os\n" + RUN), "nice python3 -c " + sq("import os; os.system('cd x\\nls')"),
    "python3 -c " + sq("import os\nos.system('')\nos.system('  \\n ')\nos.system('a')\nos.system('a \\\\ b')\nos.system(':\\n')\nos.system('#x\\n')\nos.system('f() {\\nls; }')"), "python3 -c " + sq("import os\nos.system('a\\nb')") + " \"$(python3 -c " + sq("import os\nos.system('a\\nb')") + ")\"",
    here("python3 -", "import os\nos.system('exit 1\\n' + '''python3 -c 'import os; os.system(\"a\\\\nb\")' ''')"), here("python3 -", "import os\nos.system('trap \"echo x\" EXIT\\nls')"), here("python3 -", "import os\nos.system('cat <<E\\nx\\nE\\nls')"), here("python3 -", "import os\nos.system('cat <<E\\nx')"), here("python3 -", "import os\nos.system('a ( b\\nc')"),
    # a PERL variable that comes to light, before or in a program
    "perl -e 'alarm 3; exec @ARGV' python3 -c " + sq("import os\nos.system('PERL\\x35OPT=x ls\\nb')"), "perl -e 'alarm 3; exec @ARGV' ls; P''ERL5OPT=x python3 -c " + sq("import os\nos.system('a\\nb')"),
    "perl -e 'alarm 3; exec @ARGV' python3 -c " + sq("import os\nos.system('a\\nb')") + "; PER\\L5OPT=x ls", "perl -e 'alarm 3; exec @ARGV' perl -e " + sq("system(\"PERL\\x{35}OPT=x perl -e 'alarm 3; exec \\@ARGV' ls\\nb\")"),
    "P''ERL5OPT=x perl -e 'exec @ARGV' python3 -c " + sq("import os\n" + "# note\n" * 400 + RUN), "python3 -c " + sq("import os\nos.system(\"perl -e 'alarm 3; exec @ARGV' ls\\nPER\\\\L5OPT=x ls\")"),
    "perl -e 'exec @ARGV' python3 -c " + sq("import os\n" + "# note\n" * 400 + "os.system('PERL\\x35OPT=x ls\\nb')"), "perl -e 'exec @ARGV' ls; echo $(python3 -c " + sq("import os\nos.system('PER\\\\L5OPT=x ls\\nb')") + ")",
    # long programs, alone and beside something re-spelled
    here("python3 -", "import os\n" + "# note\n" * 400 + RUN), "python3 -c " + sq("import os\n" + "# note\n" * 400 + RUN), "g''it status; " + here("python3 -", "import os\n" + "# note\n" * 400 + RUN), "nice python3 -c " + sq("# note\n" * 400 + RUN) + " " + "y" * 30, "FOO=1 CLAUDE_X=1 python3 -c " + sq("# note\n" * 400 + RUN) + " a",
    "python3 - <<'A' > f <<<x 2>&1\nimport os\n" + "# note\n" * 400 + RUN + "\nA", "python3 - <<'A' && cat <<B\nimport os\n" + "# note\n" * 400 + RUN + "\nA\nb\nB", "python3 -c " + sq("import os\n" + "#\u00e9" * 900 + "\n" + RUN), "x=$(python3 -c " + sq("import os\n" + "# note\n" * 400 + RUN) + ")",
    # 2,000 characters, and one to each side
] + ["python3 -c " + sq("import os\n# %s\n" % ("n" * n) + RUN) for n in range(1925, 1965)] + [
    # about as long as a command may be
    here(*x) for n in (250000,) for x in (
    ("python3 -", "import os\nx = '" + "a" * n + "'\n" + RUN), ("python3 -", "import os\nx = '" + "a\\\\" * (n // 3) + "'\n" + RUN), ("python3 -", "import os\nos.system('''" + "echo a\n" * (n // 7) + BAD + "''')"), ("python3 -", "import os\n# " + "'" * n + "\n" + RUN),
    ("python3 -", "import os\nos.system(f'''" + "{a}" * (n // 3) + "\n" + BAD + "''')"), ("python3 -", "import os\nx = \"\"\"" + "\"\"a" * (n // 3) + "\"\"\"\n" + RUN), ("node", "/*" + " * '" * (n // 4) + "*/ execSync('a\\nb')"), ("node", "/*" * (n // 2) + " execSync('a\\nb')"), ("node", "execSync(`" + "${a}" * (n // 4) + "\n`)"),
    ("node", "execSync(`" + "${'" * (n // 4) + "\n`)"), ("ruby", "=begin\n" + "it's\n" * (n // 5) + "=end\nsystem \"a\\nb\""), ("ruby", "system(<<~A)\n" + "echo it's\n" * (n // 10) + "A"), ("perl", "=pod\n" + "it's\n" * (n // 5) + "\n=cut\nsystem \"a\\nb\""), ("perl", "print <<A;\n" + "$x \\n \\\n" * (n // 8) + "\nA\nsystem \"a\\nb\""),
    ("perl", "system(q(" + "(a)" * (n // 3) + "\nb))"), ("perl", "q(" * (n // 2) + " system"), ("php", "/*" + "'" * n + "*/ exec(\"a\\nb\");"), ("php", "exec(\"" + "{$a}${b}$c" * (n // 10) + "\n\");"), ("python3 -", "os.system(" + "a." * (n // 2) + "b)"), ("python3 -", "system " + "x" * n), ("python3 -", "system " + "1.x" * (n // 3)),
    ("python3 -", "system " + " " * n), ("python3 -", "system\n" + "\n" * n), ("node", "system " + "/" * n), ("perl", "system " + "'" * (n - 1)), ("python3 -", "system " + "\"\"\"" * (n // 3)), ("python3 -", "system " + "(" * n), ("python3 -", "system " + "x=" * (n // 2)), ("python3 -", "system " + "[1," * (n // 6)),
    ("python3 -", "import os\nos.system('" + "%s" * (n // 2) + "\\n' % ('a',))"), ("python3 -", "import os\nos.system('" + "{}" * (n // 2) + "\\n'.format('a'))"), ("python3 -", "import os\nos.system('" + "{ " * (n // 2) + "\\n'.format('a'))"), ("node", "execSync('a\\nb', {" + "shell" * (n // 5) + "})"),
    ("python3 -", "import os\nos.system('" + "\\x41" * (n // 4) + "\\n')"), ("python3 -", "import os\nos.system('" + "a " * (n // 2) + "\\nb'.replace(' ', '  '))"), ("python3 -", "import os\nos.system(('" + "aa" * (n // 2) + "\\nb').replace('a', 'bb'))"),
)] + ["echo %s | base64 -d | python3" % base64.b64encode(p.encode()).decode() for p in PIPED] + [
    "echo %s | base64 -d | python3 -" % base64.b64encode(b"import os\n# \xff\xfe\nos.system('a\\n\xc3\xa9 \xff')").decode()]
