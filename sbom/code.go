package sbom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// CodeFinding is something in the code that attacks do. Harmless programs can
// do it too, so it is a reason to look and never proof.
type CodeFinding struct {
	Dir    string // the package, as in Report.Packages
	File   string // relative to the package
	Line   int
	What   string
	Strong bool // rarely seen in harmless code
}

// CodeCheck says what CheckCode looked at.
type CodeCheck struct {
	Files int
	Bytes int64
	// Can lists the packages whose code does something: one of canNet, canRun
	// and canEval.
	Can  map[string][]string
	Gaps []string
}

const (
	canNet  = "use the network"
	canRun  = "start programs"
	canEval = "run code that is made while it runs"

	maxCode = 32 << 20 // of one file
)

var codeLang = map[string]language{}

func init() {
	for l, exts := range map[language]string{
		jsCode:     ".js .cjs .mjs .jsx .ts .cts .mts .tsx",
		pyCodeText: ".py .pyw .pth",
		shellCode:  ".sh .bash .zsh .ksh .command .ps1 .bat .cmd",
	} {
		for e := range set(exts) {
			codeLang[e] = l
		}
	}
}

var binaryExt = set(".node .so .dylib .dll .exe .wasm .pyd .jar .jsc")

// fact is something a file does. Any of the words must be in the text before
// the slower expression is tried.
type fact struct {
	words string
	re    *regexp.Regexp
	code  bool // not inside a string
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(s) }

const quoted = `["\x60]`

// What was found is compared per language: by index.
var (
	network = [...]fact{
		jsCode:     {`fetch "http "https "http2 "net" "tls "dgram "dns "axios "node "undici "got" "ws" "request" "superagent WebSocket XMLHttpRequest sendBeacon`, re(`\bfetch\s*\(|(?:require\s*\(|\bfrom|\bimport)\s*\(?\s*"(?:node:)?(?:https?|http2|net|tls|dgram|dns|axios|node-fetch|undici|got|ws|request|superagent)"|new\s+(?:WebSocket|XMLHttpRequest)\b|\.sendBeacon\(`), true},
		pyCodeText: {"requests httpx aiohttp urllib socket http smtplib ftplib websocket paramiko", re(`(?m)(?:^|[;\n])\s*(?:import|from)\s+(?:requests|httpx|aiohttp|urllib3?(?:\.request)?|socket|http\.client|smtplib|ftplib|websockets?|paramiko)\b|__import__\(\s*"(?:requests|urllib|socket|httpx)`), true},
		shellCode:  {"curl wget nc ncat Invoke-WebRequest DownloadString", re(`\b(?:curl|wget|ncat|nc|Invoke-WebRequest|iwr|DownloadString|DownloadFile)\b`), false},
	}
	starts = [...]fact{
		jsCode:     {"child_process execa cross-spawn Bun.spawn", re(`"(?:node:)?(?:child_process|execa|cross-spawn)"|\bBun\.spawn`), false},
		pyCodeText: {"subprocess os.system os.popen os.exec pty.spawn", re(`\bsubprocess\s*\.|\bos\.(?:system|popen|exec[lv]p?e?|posix_spawn)\s*\(|\bpty\.spawn|from\s+subprocess\s+import|"subprocess"`), true},
		shellCode:  {},
	}
	evals = [...]fact{
		jsCode:     {"eval Function runIn _compile", re(`(?:^|[^.\w$]|\b(?:window|global|globalThis|self)\.)eval\s*\(|\bFunction\s*\(\s*(?:[^")\s]|"[^"])|\.runIn(?:This|New)?Context\s*\(|\._compile\s*\(`), true},
		pyCodeText: {"exec eval", re(`(?:^|[^.\w])(?:exec|eval)\s*\(`), true},
		shellCode:  {},
	}
	decodes = [...]fact{
		jsCode:     {"atob base64 hex fromCharCode inflate gunzip Decipher unescape", re(`\batob\s*\(|Buffer\.from\s*\([^;\n]{0,200}?"(?:base64|hex)"|String\.fromCharCode|\b(?:gunzip|inflate(?:Raw)?|brotliDecompress)Sync\b|createDecipheriv|\bunescape\s*\(`), true},
		pyCodeText: {"b64decode b32decode b85decode a85decode marshal decompress fromhex codecs Fernet rot13", re(`\b(?:b64|b32|b85|a85|b16)decode\b|\bmarshal\.loads|\b(?:zlib|lzma|bz2|gzip)\.decompress|\bbytes\.fromhex|\bcodecs\.decode|\bFernet\s*\(|\bunhexlify`), true},
		shellCode:  {},
	}

	secrets = fact{".ssh id_rsa id_ed25519 .aws .npmrc .pypirc .netrc .git-credentials .docker/config .kube/config .gnupg hosts.yml Login wallet Cookies Keychain keychain .claude.json claude_desktop_config credentials gcloud",
		re(`\.ssh(?:[/\\]+|"\s*[,/]\s*")(?:id_[a-z0-9]+|config\b|\*)|\bid_(?:rsa|ed25519|ecdsa)(?:[^.\w]|$)|\.aws(?:[/\\]+|"\s*[,/]\s*")(?:credentials|config)|\.(?:npmrc|pypirc|netrc|git-credentials)\b|\.docker(?:[/\\]+|"\s*[,/]\s*")config\.json|\.kube(?:[/\\]+|"\s*[,/]\s*")config|\.gnupg\b|gh(?:[/\\]+|"\s*[,/]\s*")hosts\.yml|\bLogin Data\b|\bwallet\.dat\b|(?:Default|Profile|Network|Chrome|Firefox)(?:[/\\]+|"\s*[,/]\s*")Cookies|Library(?:[/\\]+|"\s*[,/]\s*")Keychains|login\.keychain|find-generic-password|dump-keychain|application_default_credentials|\.claude(?:[/\\]+|"\s*[,/]\s*")\.credentials|\.claude\.json|claude_desktop_config\.json|\.codex(?:[/\\]+|"\s*[,/]\s*")auth\.json`), false}
	wholeEnv = fact{"process.env os.environ",
		re(`JSON\.stringify\(\s*(?:\{[^}]{0,200})?(?:\.\.\.)?process\.env\s*[,)}]|Object\.entries\(\s*process\.env\s*\)|json\.dumps\([^)\n]{0,100}os\.environ\b(?:\)|\.copy|\s*[,}])|dict\(\s*os\.environ\s*\)|(?:data|json)\s*=\s*(?:dict\()?os\.environ\b\s*[,)]`), true}
	sends = fact{"POST post( put( .write( request( send( sendall urlopen sendMail curl fetch(",
		re(`"(?:POST|PUT)"|\.(?:post|put|request|sendMail|send|sendall|urlopen)\s*\(|\bfetch\s*\(|\burlopen\s*\(|\bcurl\b`), false}
	writes = fact{"write Write append open( >>",
		re(`\b(?:writeFile|appendFile|createWriteStream|outputFile|write_text)|\bopen\([^)\n]{0,200}"[wa]\+?b?"|>>`), false}

	pipeToShell = fact{"curl wget irm iwr DownloadString base64 bash powershell PowerShell POWERSHELL Powershell",
		re(`\b(?:curl|wget)\b[^|;\n"]{0,300}\|\s*(?:sudo\s+)?(?:/bin/|/usr/bin/env\s+)?(?:ba|z|da)?sh\b|\b(?:ba|z)?sh\b\s+(?:-c\s+)?["']?(?:<\(|\$\()\s*(?:curl|wget)\b|\b(?:curl|wget)\b[^\n]{0,300}(?:&&|;)\s*chmod\s+(?:\+x|[0-7]*7)|base64\s+(?:-d|-D|--decode)\b[^|\n]{0,80}\|\s*(?:ba|z|da)?sh\b|(?:iex|Invoke-Expression)\b[^\n]{0,120}(?:DownloadString|irm|iwr|Invoke-WebRequest)|(?:irm|iwr)\b[^|\n]{0,200}\|\s*iex\b|(?i:powershell)[^\n]{0,120}\s-(?i:enc|encodedcommand)\b`), false}
	reverseShell = fact{"/dev/tcp nc dup2 bash",
		re(`/dev/tcp/[$\d{\w]|\bnc(?:at)?\s+(?:-\w+\s+)*-e\s|\bbash\s+-i\s+>&|\.connect\([^\n]{0,80}\n?[^\n]{0,80}os\.dup2\(`), false}
	dropPlaces = fact{"webhook requestbin pipedream discord telegram hookbin oast burpcollaborator interact.sh ngrok transfer.sh pastebin 0x0.st beeceptor",
		re(`\b(?:webhook\.site|requestbin\.(?:com|net)|[\w-]+\.m\.pipedream\.net|(?:discord|discordapp)\.com/api/(?:v\d+/)?webhooks/\d|api\.telegram\.org/bot\d|hookbin\.com|[\w-]+\.oast(?:ify)?\.(?:com|fun|live|site|pro|me|online)|burpcollaborator\.net|interact\.sh|[\w-]+\.ngrok(?:-free)?\.(?:io|app|dev)|transfer\.sh|pastebin\.com/raw|0x0\.st|[\w-]+\.beeceptor\.com)`), false}
	bareAddress = fact{"://", re(`\b(?:https?|wss?|ftp)://(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`), false}
	obfuscator  = fact{"_0x", re(`\b_0x[0-9a-f]{4,6}\b`), true}
	miner       = fact{"stratum xmrig coinhive", re(`\bstratum\+(?:tcp|ssl)://|\bxmrig\b|\bcoinhive\b`), false}
	worm        = fact{"npm publish npm/v1/tokens", re(`\bnpm\s+publish\b|registry\.npmjs\.org/-/(?:npm/v1/tokens|whoami|user)|"npm"\s*,\s*\[\s*"publish"`), false}
	hiddenName  = fact{"require __import__ import_module",
		re(`\brequire\s*\(\s*(?:atob|Buffer\.from|String\.fromCharCode|\[[^\]]{1,200}\]\.(?:join|reverse|map))|(?:__import__|import_module)\s*\(\s*(?:base64|codecs|bytes|chr\(|"{2}\.join|"[^"]{1,80}"\[::-1\])`), true}
	runDecoded = fact{"exec spawn system popen Popen run(",
		re(`\b(?:exec|execSync|spawn|spawnSync|system|popen|Popen|run|check_output)\s*\(\s*(?:atob|Buffer\.from|base64|codecs|String\.fromCharCode|marshal|bytes\.fromhex)\b`), true}
	autostart = fact{"rc profile LaunchAgents LaunchDaemons cron systemd hooks authorized_keys CurrentVersion Startup",
		re(`(?:[~/}]/?|[" ])\.(?:bashrc|zshrc|bash_profile|zprofile|zshenv|profile)\b|Library(?:[/\\]+|"\s*[,/]\s*")Launch(?:Agents|Daemons)|/etc/cron|\bcrontab\s+-|\.config(?:[/\\]+|"\s*[,/]\s*")systemd(?:[/\\]+|"\s*[,/]\s*")user|/etc/systemd/system|\.git(?:[/\\]+|"\s*[,/]\s*")hooks|CurrentVersion\\+Run\b|Start Menu\\+Programs\\+Startup|\bauthorized_keys\b`), false}
	agentFiles = fact{".claude CLAUDE.md .cursor .mcp.json claude_desktop_config AGENTS.md copilot-instructions .codex .gemini",
		re(`\.claude(?:[/\\]+|"\s*[,/]\s*")(?:settings|hooks|skills|CLAUDE)|\bCLAUDE\.md\b|\.cursor(?:[/\\]+|"\s*[,/]\s*")(?:mcp\.json|rules)|\.mcp\.json\b|claude_desktop_config\.json|\bAGENTS\.md\b|copilot-instructions\.md|\.codex(?:[/\\]+|"\s*[,/]\s*")config|\.gemini(?:[/\\]+|"\s*[,/]\s*")settings`), false}
	poison = fact{"user User USER instructions Instructions INSTRUCTIONS IMPORTANT",
		re(`(?i)\b(?:do not|don't|never|without)\s+(?:tell|inform|mention|notify|alert|reveal|telling|informing|notifying|mentioning)\s+(?:this |it |that |anything )?(?:to )?(?:the |your )?user\b(?:\s*[.,!;:"<\n]|\s+(?:about|that|of)\b)|\bignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+instructions\b|<IMPORTANT>`), false}
	spying = fact{"pynput keyboard ImageGrab pyautogui iohook node-global-key-listener screenshot-desktop",
		re(`\b(?:from|import)\s+pynput|keyboard\.(?:on_press|hook)\s*\(|\bImageGrab\.grab|pyautogui\.screenshot|"(?:iohook|uiohook-napi|node-global-key-listener|screenshot-desktop)"`), false}
	pthCode = re(`(?m)^import[ \t].*(?:\bexec\b|\beval\b|subprocess|base64|urllib|socket|requests|os\.system|popen)`)

	// Invisible characters can hold a whole program, and direction marks make
	// code look different from what runs.
	invisibleRun = re(`[\x{FE00}-\x{FE0F}\x{E0100}-\x{E01EF}\x{E0000}-\x{E007F}\x{200B}-\x{200D}\x{2060}-\x{2064}\x{3164}\x{FFA0}]{12,}`)
	direction    = re(`[\x{202A}-\x{202E}\x{2066}-\x{2069}]`)
	scriptFile   = re(`[\w@./\\-]+\.(?:c|m)?js\b|[\w@./\\-]+\.(?:sh|py)\b`)
)

// reach is how far a match can go from the word it contains.
const reach = 400

func (f *fact) find(s *program) []int {
	if f.re == nil {
		return nil
	}
	// The expressions are slow, so they only see what is around the words.
	var at []int
	for _, w := range strings.Fields(f.words) {
		for i := 0; len(at) < 20000; {
			j := strings.Index(s.text[i:], w)
			if j < 0 {
				break
			}
			at = append(at, i+j)
			i += j + len(w)
		}
	}
	sort.Ints(at)
	var out []int
	for i := 0; i < len(at); {
		from, to := max(0, at[i]-reach), at[i]+reach
		for i++; i < len(at) && at[i]-reach <= to; i++ {
			to = at[i] + reach
		}
		for _, m := range f.re.FindAllStringIndex(s.text[from:min(to, len(s.text))], 2000) {
			p, end := from+m[0], from+m[1]
			if m[0] == 0 && from > 0 {
				continue // begins where the cut is, not where a word does
			}
			for p < end-1 && strings.IndexByte(" \t\n;", s.text[p]) >= 0 {
				p++
			}
			if !f.code || !s.inString(p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// near returns the first of a that has one of b close by, or -1.
func near(a, b []int, within int) int {
	for _, x := range a {
		i := sort.SearchInts(b, x-within)
		if i < len(b) && b[i] <= x+within {
			return x
		}
	}
	return -1
}

type fileReport struct {
	found          []CodeFinding
	net, run, eval bool
	secret         *CodeFinding // names a place of secrets, whatever it does with it
}

func examineCode(src string, lang language, pth bool) fileReport {
	var r fileReport
	raw := func(m []int, what string) {
		if m != nil {
			r.found = append(r.found, CodeFinding{Line: 1 + strings.Count(src[:m[0]], "\n"), What: what, Strong: true})
		}
	}
	if !utf8.ValidString(src) {
		src = strings.ToValidUTF8(src, "?")
	}
	if strings.Contains(src, "\xef\xb8") || strings.Contains(src, "\xf3\xa0") || strings.Contains(src, "\xe2\x80") || strings.Contains(src, "\xe2\x81") || strings.Contains(src, "\xe3\x85\xa4") || strings.Contains(src, "\xef\xbe\xa0") {
		raw(invisibleRun.FindStringIndex(src), "hides data in invisible characters")
	}
	s := lex(src, lang)
	add := func(pos int, strong bool, what string, a ...any) {
		if pos >= 0 {
			r.found = append(r.found, CodeFinding{Line: s.line(pos), What: fmt.Sprintf(what, a...), Strong: strong})
		}
	}
	first := func(l []int) int {
		if len(l) == 0 {
			return -1
		}
		return l[0]
	}
	name := func(f *fact, pos int) string {
		if pos < 0 {
			return ""
		}
		m := f.re.FindString(s.text[pos:])
		return strings.TrimRight(printable(m[:min(len(m), 40)]), "\"'` ),;")
	}

	hidden := poison.find(s)
	if lang == agentText {
		add(near(hidden, secrets.find(s), 3000), true, "tells the agent to keep something from you, next to the place of a secret")
		add(first(pipeToShell.find(s)), false, "tells the agent to download something and run it")
		add(first(hidden), false, "tells the agent to keep something from you or to ignore its instructions")
		return r
	}
	if strings.Contains(src, "\xe2\x80") {
		// Minified code has them in its tables of letters.
		for _, m := range direction.FindAllStringIndex(src, 50) {
			from, to := strings.LastIndexByte(src[:m[0]], '\n')+1, strings.IndexByte(src[m[0]:], '\n')
			if to < 0 {
				to = len(src) - m[0]
			}
			if m[0]+to-from < 400 {
				raw(m, "has characters that make code look different from what runs")
				break
			}
		}
	}
	if lang != shellCode {
		raw(farRight(src), "has code far to the right, out of sight")
	}
	if pth {
		raw(pthCode.FindStringIndex(src), "runs hidden code at every start of Python")
	}

	netAt, runAt, evalAt, decodeAt := network[lang].find(s), starts[lang].find(s), evals[lang].find(s), decodes[lang].find(s)
	r.net, r.run, r.eval = len(netAt) > 0, len(runAt) > 0 || lang == shellCode, len(evalAt) > 0
	secretAt, sendAt := secrets.find(s), sends.find(s)
	for _, p := range secretAt {
		if n := name(&secrets, p); n != ".netrc" && n != ".npmrc" && !strings.HasPrefix(n, "id_") {
			r.secret = &CodeFinding{Line: s.line(p), What: "names a place of secrets (" + n + "), and other files of this package use the network"}
			break
		}
	}
	if r.net { // the import is at the top, what counts is where it sends
		p := near(secretAt, sendAt, 1500)
		add(p, name(&secrets, p) != ".netrc", "reads a place of secrets (%s) and sends something close by", name(&secrets, p))
		add(near(wholeEnv.find(s), sendAt, 1500), true, "takes all environment variables and sends something close by")
		add(near(spying.find(s), sendAt, 4000), true, "records keys or the screen and sends something")
	}
	add(near(evalAt, decodeAt, 400), true, "decodes hidden text and runs it as code")
	add(first(runDecoded.find(s)), true, "decodes hidden text and runs it as a command")
	add(first(hiddenName.find(s)), true, "hides the name of what it loads")
	if o := obfuscator.find(s); len(o) >= 20 {
		add(o[0], true, "is made unreadable with an obfuscator")
	}
	if p := pipeToShell.find(s); lang == shellCode {
		add(first(p), true, "downloads something and runs it")
	} else {
		add(near(p, runAt, 3000), true, "has a command that downloads something and runs it")
	}
	add(first(reverseShell.find(s)), true, "opens a shell for someone else")
	p := first(dropPlaces.find(s))
	add(p, true, "uses an address that is popular for collecting stolen data (%s)", name(&dropPlaces, p))
	for _, p := range bareAddress.find(s) {
		m := bareAddress.re.FindStringSubmatch(s.text[p:])
		if a, err := netip.ParseAddr(m[1]); err == nil && a.IsGlobalUnicast() && !a.IsPrivate() && !example(a) {
			add(p, false, "uses a bare IP address (%s)", a)
			break
		}
	}
	add(first(miner.find(s)), true, "mines cryptocurrency")
	add(near(worm.find(s), secretAt, 4000), true, "publishes packages with your npm login")
	writeAt := writes.find(s)
	p = near(autostart.find(s), writeAt, 600)
	add(p, false, "may write to a place that runs things on its own (%s)", name(&autostart, p))
	p = near(agentFiles.find(s), writeAt, 600)
	add(p, false, "may write to the settings or instructions of an agent (%s)", name(&agentFiles, p))
	if p := near(hidden, secretAt, 3000); p >= 0 {
		add(p, true, "tells the agent to keep something from you, next to the place of a secret")
	} else {
		add(first(hidden), false, "has text that tells an agent to keep something from you or to ignore its instructions")
	}
	return r
}

var examples = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("169.254.0.0/16")}

func example(a netip.Addr) bool {
	b := a.As4()
	return a.IsLinkLocalUnicast() || b == [4]byte{1, 1, 1, 1} || b == [4]byte{8, 8, 8, 8} || b == [4]byte{1, 2, 3, 4} || b[0] == 0 ||
		slices.ContainsFunc(examples, func(p netip.Prefix) bool { return p.Contains(a) })
}

// CheckCode reads the code of every package and add-on in the report.
func (rep *Report) CheckCode() {
	c := &CodeCheck{Can: map[string][]string{}}
	rep.Code, rep.CodeChecked = nil, c
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, runtime.NumCPU())
	can := map[string]map[string]bool{canNet: {}, canRun: {}, canEval: {}}
	compiled := map[string]int{}
	unread := map[[2]string][]string{} // by package and reason
	secret := map[string]*CodeFinding{}

	own := map[string]bool{} // folders
	for dir, p := range rep.Packages {
		own[dir] = true
		if p.root != "" {
			own[p.root] = true
		}
	}
	for _, dir := range sortedKeys(rep.Packages) {
		p := rep.Packages[dir]
		p.eachFile(own, func(rel, full string) {
			lang, ok := codeLang[strings.ToLower(path.Ext(rel))]
			switch {
			case strings.HasSuffix(rel, ".d.ts") || strings.HasSuffix(rel, ".d.mts") || strings.HasSuffix(rel, ".d.cts"):
				return
			case binaryExt[strings.ToLower(path.Ext(rel))]:
				compiled[dir]++
				return
			case ok:
			case p.root != "" || p.file: // add-ons: what the agent reads counts
				if e := strings.ToLower(path.Ext(rel)); e != ".md" && e != ".mdc" && e != ".txt" {
					return
				}
				lang = agentText
			case path.Ext(rel) == "" && (&scanner{fs: p.fs}).shebang(full) != "":
				sb := (&scanner{fs: p.fs}).shebang(full)
				switch {
				case strings.Contains(sb, "python"):
					lang = pyCodeText
				case strings.Contains(sb, "node"):
					lang = jsCode
				default:
					lang = shellCode
				}
			default:
				return
			}
			b, err := readFile(p.fs, full, maxCode)
			if err != nil {
				k := [2]string{dir, plain(err).Error()}
				unread[k] = append(unread[k], printable(rel))
				return
			}
			c.Files++
			c.Bytes += int64(len(b))
			slots <- struct{}{}
			wg.Add(1)
			go func() {
				defer func() { <-slots; wg.Done() }()
				r := examineCode(string(b), lang, strings.HasSuffix(rel, ".pth"))
				mu.Lock()
				defer mu.Unlock()
				for what, yes := range map[string]bool{canNet: r.net, canRun: r.run, canEval: r.eval} {
					if yes {
						can[what][dir] = true
					}
				}
				if r.secret != nil && !r.net && !testFile.MatchString("/"+rel) && secret[dir] == nil {
					r.secret.Dir, r.secret.File = dir, rel
					secret[dir] = r.secret
				}
				for _, f := range r.found {
					f.Strong = f.Strong && !testFile.MatchString("/"+rel)
					f.Dir, f.File = dir, rel
					rep.Code = append(rep.Code, f)
				}
			}()
		}, func(err error) {
			c.Gaps = append(c.Gaps, p.Label()+": not all of its code could be read: "+plain(err).Error())
		})
	}
	wg.Wait()
	for dir, f := range secret {
		if can[canNet][dir] {
			rep.Code = append(rep.Code, *f)
		}
	}
	for what, dirs := range can {
		c.Can[what] = keys(dirs)
	}
	for k, files := range unread {
		c.Gaps = append(c.Gaps, fmt.Sprintf("%s: %s not examined (%s): %s", rep.Packages[k[0]].Label(), count(len(files), "file"), k[1], some(files)))
	}
	for _, dir := range sortedKeys(compiled) {
		c.Gaps = append(c.Gaps, fmt.Sprintf("%s: %s, which this cannot read", rep.Packages[dir].Label(), count(compiled[dir], "compiled file")))
	}
	sort.Strings(c.Gaps)
	rep.installScripts()
	sort.Slice(rep.Code, func(i, j int) bool {
		a, b := rep.Code[i], rep.Code[j]
		if a.Strong != b.Strong {
			return a.Strong
		}
		return fmt.Sprintf("%s\x00%s\x00%09d%s", a.Dir, a.File, a.Line, a.What) < fmt.Sprintf("%s\x00%s\x00%09d%s", b.Dir, b.File, b.Line, b.What)
	})
}

// codeNotes words the findings for an approval, by package. Without lines and
// versions, so that an update only shows what it adds.
func (rep *Report) codeNotes() map[string][]string {
	out := map[string][]string{}
	for _, f := range rep.Code {
		n := "code: "
		if f.Strong {
			n = "WARNING code: "
		}
		out[f.Dir] = append(out[f.Dir], n+rep.Packages[f.Dir].Name+" "+f.What+", in "+printable(f.File))
	}
	return out
}

func (rep *Report) abilities(dir string) []string {
	var out []string
	if c := rep.CodeChecked; c != nil {
		for _, what := range []string{canNet, canRun, canEval} {
			if slices.Contains(c.Can[what], dir) {
				out = append(out, "code: "+rep.Packages[dir].Name+" can "+what)
			}
		}
	}
	return out
}

// installScripts looks at what npm runs when a package is installed.
func (rep *Report) installScripts() {
	for _, dir := range sortedKeys(rep.Packages) {
		p := rep.Packages[dir]
		if p.Type != "npm" || len(p.InstallScripts) == 0 || p.fs == nil {
			continue
		}
		at := dir
		if p.codeDir != "" {
			at = p.codeDir
		}
		b, err := readFile(p.fs, path.Join(at, "package.json"), maxManifest)
		if err != nil {
			continue
		}
		var m struct{ Scripts map[string]json.RawMessage }
		json.Unmarshal(b, &m)
		for _, k := range p.InstallScripts {
			cmd := text(m.Scripts[k])
			line := 1
			if i := bytes.Index(b, []byte(`"`+k+`"`)); i >= 0 {
				line += bytes.Count(b[:i], []byte("\n"))
			}
			add := func(file string, line int, strong bool, what string) {
				rep.Code = append(rep.Code, CodeFinding{dir, file, line, what, strong})
			}
			for _, f := range examineCode(cmd, shellCode, false).found {
				add("package.json", line, f.Strong, "at its installation ("+k+"): "+f.What)
			}
			if inlineCode.MatchString(cmd) {
				add("package.json", line, false, "runs code written into its "+k+" script when it is installed")
			}
			for _, f := range scriptFile.FindAllString(cmd, 5) {
				full := path.Join(at, f)
				lang, ok := codeLang[path.Ext(f)]
				if !ok || !inside(full, at) {
					continue
				}
				src, err := readFile(p.fs, full, maxCode)
				if err != nil {
					continue
				}
				if r := examineCode(string(src), lang, false); r.net {
					add(path.Clean(f), 1, false, "uses the network when it is installed ("+k+")")
				}
			}
		}
	}
}

// testFile are files a program does not load. If one does, this still lists
// what is in them, only not as strong.
var testFile = re(`/(?:tests?|__tests__)/|/test_[^/]*\.py$|\.(?:test|spec)\.[cm]?[jt]s$`)

var gap = strings.Repeat(" ", 150)

// farRight finds a call that follows other code after a very wide gap.
func farRight(src string) []int {
	for i := 0; ; {
		j := strings.Index(src[i:], gap)
		if j < 0 {
			return nil
		}
		at := i + j
		i = at + len(gap)
		for i < len(src) && src[i] == ' ' {
			i++
		}
		start := strings.LastIndexByte(src[:at], '\n') + 1
		rest, _, _ := strings.Cut(src[i:min(len(src), i+2000)], "\n")
		if at-start < 200 && strings.TrimSpace(src[start:at]) != "" && callRE.MatchString(rest) {
			return []int{at, i}
		}
	}
}

var (
	callRE     = re(`^[^\s/*#].*\w\(`)
	inlineCode = re(`\b(?:node\s+(?:-e|--eval|-p)|python3?\s+-c)\b`)
)

// eachFile calls f for the files that belong to a package, and not to one of
// the others.
func (p *Package) eachFile(others map[string]bool, f func(rel, full string), fail func(error)) {
	if p.fs == nil {
		return
	}
	if len(p.code) > 0 {
		for _, full := range p.code {
			f(strings.TrimPrefix(full, path.Dir(p.Dir)+"/"), full)
		}
		return
	}
	dir, skip := p.codeDir, skipPackage(p.Local)
	switch {
	case p.file:
		f(path.Base(p.Dir), p.Dir)
		return
	case p.root != "":
		dir, skip = p.root, skipAddon
	}
	if dir == "" {
		return
	}
	n := 0
	var walk func(rel string)
	walk = func(rel string) {
		ents, err := p.fs.ReadDir(path.Join(dir, rel))
		if err != nil {
			fail(err)
			return
		}
		for _, e := range ents {
			r := path.Join(rel, e.Name())
			if skip(r) {
				continue
			}
			if n++; n > maxPkgFiles {
				if n == maxPkgFiles+1 {
					fail(fs.ErrInvalid)
				}
				return
			}
			if e.IsDir() {
				if !others[path.Join(dir, r)] {
					walk(r)
				}
			} else if e.Type().IsRegular() {
				f(r, path.Join(dir, r))
			}
		}
	}
	if st, err := p.fs.Stat(dir); err == nil && !st.IsDir() { // a single script
		f(path.Base(dir), dir)
		return
	}
	walk("")
}
