package cmdinfo

import (
	"strings"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/codewandler/cmdrisk/internal/parse"
)

// registry is the single source of truth for command classification.
// Each entry describes what behaviors a command produces, which subcommands
// are supported, and how to extract targets from arguments.
var registry = map[string]CommandDef{

	// ---------------------------------------------------------------
	// Simple commands (no subcommands, legacy commandPatterns still
	// handle their semantic resolution — registry provides metadata)
	// ---------------------------------------------------------------
	// Commands with legacy arg-scanning in commandPatterns / operationKindForExecutable.
	// BaseBehavior is empty so resolveFromRegistry returns nil and falls through
	// to the legacy path. The registry provides metadata only (ExpectsTarget, NeedsEndpoint).
	"cp":    {BaseExpectsTarget: true},
	"mv":    {BaseExpectsTarget: true},
	"rm":    {BaseExpectsTarget: true},
	"cat":   {BaseExpectsTarget: true},
	"mkdir": {BaseExpectsTarget: true},
	"chmod": {BaseExpectsTarget: true},
	"scp":   {BaseExpectsTarget: true},
	"rsync": {BaseExpectsTarget: true},
	"curl":  {BaseExpectsTarget: true, BaseNeedsEndpoint: true},
	"wget":  {BaseExpectsTarget: true, BaseNeedsEndpoint: true},
	"ab":    {BaseExpectsTarget: true, BaseNeedsEndpoint: true},
	"ssh":   {BaseExpectsTarget: true, BaseNeedsEndpoint: true},
	"dd":    {BaseExpectsTarget: true},

	// Simple commands — registry handles both metadata and operations
	"chown":     {BaseBehavior: model.BehaviorFilesystemWrite},
	"touch":     {BaseBehavior: model.BehaviorFilesystemWrite},
	"ln":        {BaseBehavior: model.BehaviorFilesystemWrite},
	"tar":       {BaseBehavior: model.BehaviorFilesystemWrite},
	"zip":       {BaseBehavior: model.BehaviorFilesystemWrite},
	"unzip":     {BaseBehavior: model.BehaviorFilesystemWrite},
	"gzip":      {BaseBehavior: model.BehaviorFilesystemWrite},
	"kill":      {BaseBehavior: model.BehaviorPersistenceModify},
	"killall":   {BaseBehavior: model.BehaviorPersistenceModify},
	"pkill":     {BaseBehavior: model.BehaviorPersistenceModify},
	"ping":      {BaseBehavior: model.BehaviorNetworkFetch},
	"host":      {BaseBehavior: model.BehaviorNetworkFetch},
	"dig":       {BaseBehavior: model.BehaviorNetworkFetch},
	"nslookup":  {BaseBehavior: model.BehaviorNetworkFetch},
	"whois":     {BaseBehavior: model.BehaviorNetworkFetch},
	"traceroute":{BaseBehavior: model.BehaviorNetworkFetch},
	"nano":      {BaseBehavior: model.BehaviorFilesystemWrite},
	"vim":       {BaseBehavior: model.BehaviorFilesystemWrite},
	"nvim":      {BaseBehavior: model.BehaviorFilesystemWrite},
	"vi":        {BaseBehavior: model.BehaviorFilesystemWrite},
	"mkfs":      {}, // legacy path handles device target extraction
	"wipefs":    {}, // legacy path handles device target extraction
	"systemctl": {}, // legacy arg-scanning extracts service name as target
	"crontab":   {}, // legacy path handles operations

	// ---------------------------------------------------------------
	// Go toolchain
	// ---------------------------------------------------------------
	"go": {
		Subcommands: map[string]SubcommandDef{
			"build":    {Behavior: model.BehaviorFilesystemWrite},
			"install":  {Behavior: model.BehaviorFilesystemWrite}, // CustomOps refines local vs remote
			"test":     {Behavior: model.BehaviorCommandExecution},
			"run":      {Behavior: model.BehaviorCommandExecution},
			"generate": {Behavior: model.BehaviorDynamicExecution},
			"get":      {Behavior: model.BehaviorNetworkFetch},
			"clean":    {Behavior: model.BehaviorFilesystemDelete},
			"env":      {Behavior: model.BehaviorFilesystemRead},
			"fmt":      {Behavior: model.BehaviorFilesystemWrite},
			"tool":     {}, // CustomOps handles pprof/cover
			"mod":      {}, // CustomOps handles sub-subcommands
			"work":     {}, // CustomOps handles sub-subcommands
			// Read-only / benign
			"vet":     {},
			"doc":     {},
			"version": {},
			"list":    {},
			"help":    {},
		},
		CustomOps:    goCustomOps,
		FlagPrefixes: []FlagPrefix{{Flag: "-C", HasValue: true}},
	},

	// ---------------------------------------------------------------
	// Git
	// ---------------------------------------------------------------
	"git": {
		BaseBehavior: model.BehaviorNetworkFetch,
		Subcommands: map[string]SubcommandDef{
			// Network operations (requires_approval)
			"clone":     {Behavior: model.BehaviorNetworkFetch, NeedsEndpoint: true},
			"fetch":     {Behavior: model.BehaviorNetworkFetch},
			"pull":      {Behavior: model.BehaviorNetworkFetch},
			"push":      {Behavior: model.BehaviorNetworkFetch},
			"submodule": {Behavior: model.BehaviorNetworkFetch},
			// Local write operations (allow)
			"checkout":    {Behavior: model.BehaviorFilesystemWrite},
			"switch":      {Behavior: model.BehaviorFilesystemWrite},
			"merge":       {Behavior: model.BehaviorFilesystemWrite},
			"rebase":      {Behavior: model.BehaviorFilesystemWrite},
			"cherry-pick": {Behavior: model.BehaviorFilesystemWrite},
			"revert":      {Behavior: model.BehaviorFilesystemWrite},
			"add":         {Behavior: model.BehaviorFilesystemWrite},
			"reset":       {Behavior: model.BehaviorFilesystemWrite},
			"stash":       {Behavior: model.BehaviorFilesystemWrite},
			"apply":       {Behavior: model.BehaviorFilesystemWrite},
			"init":        {Behavior: model.BehaviorFilesystemWrite},
			"am":          {Behavior: model.BehaviorFilesystemWrite},
			// Local delete
			"clean": {Behavior: model.BehaviorFilesystemDelete},
			"rm":    {Behavior: model.BehaviorFilesystemDelete},
			// VCS metadata (local persistence)
			"commit": {Behavior: model.BehaviorPersistenceModify},
			"tag":    {Behavior: model.BehaviorPersistenceModify},
			"branch": {Behavior: model.BehaviorPersistenceModify},
			"config": {Behavior: model.BehaviorPersistenceModify},
			"remote": {Behavior: model.BehaviorPersistenceModify}, // CustomOps refines "remote add <url>"
			// Read-only (benign)
			"diff":         {},
			"log":          {},
			"status":       {},
			"show":         {},
			"describe":     {},
			"for-each-ref": {},
			"shortlog":     {},
			"blame":        {},
			"bisect":       {},
			"reflog":       {},
			"ls-files":     {},
			"ls-tree":      {},
			"cat-file":     {},
			"rev-parse":    {},
			"rev-list":     {},
			"name-rev":     {},
			"grep":         {},
			"worktree":     {},
		},
		CustomOps: gitCustomOps,
	},

	// ---------------------------------------------------------------
	// Docker
	// ---------------------------------------------------------------
	"docker": {
		Subcommands: map[string]SubcommandDef{
			"run":     {Behavior: model.BehaviorCommandExecution},
			"exec":    {Behavior: model.BehaviorCommandExecution},
			"build":   {Behavior: model.BehaviorFilesystemWrite},
			"buildx":  {Behavior: model.BehaviorFilesystemWrite},
			"pull":    {Behavior: model.BehaviorNetworkFetch},
			"push":    {Behavior: model.BehaviorNetworkFetch},
			"stop":    {Behavior: model.BehaviorPersistenceModify},
			"rm":      {Behavior: model.BehaviorFilesystemDelete},
			"rmi":     {Behavior: model.BehaviorFilesystemDelete},
			"kill":    {Behavior: model.BehaviorPersistenceModify},
			"restart": {Behavior: model.BehaviorPersistenceModify},
			"compose": {Behavior: model.BehaviorDynamicExecution},
			"network": {Behavior: model.BehaviorPersistenceModify},
			"volume":  {Behavior: model.BehaviorPersistenceModify},
			"system":  {Behavior: model.BehaviorFilesystemDelete},
			"tag":     {Behavior: model.BehaviorFilesystemWrite},
			"cp":      {Behavior: model.BehaviorFilesystemWrite},
			"commit":  {Behavior: model.BehaviorFilesystemWrite},
			"save":    {Behavior: model.BehaviorFilesystemWrite},
			"load":    {Behavior: model.BehaviorFilesystemRead},
			"login":   {Behavior: model.BehaviorNetworkFetch},
			"start":   {Behavior: model.BehaviorCommandExecution},
			"create":  {Behavior: model.BehaviorCommandExecution},
			"import":  {Behavior: model.BehaviorFilesystemWrite},
			"export":  {Behavior: model.BehaviorFilesystemWrite},
			// Read-only
			"ps":      {},
			"images":  {},
			"logs":    {},
			"inspect": {},
			"stats":   {},
			"top":     {},
			"port":    {},
			"diff":    {},
			"history": {},
			"info":    {},
			"version": {},
			"search":  {},
			"events":  {},
		},
		FlagPrefixes: []FlagPrefix{
			{Flag: "--context", HasValue: true},
			{Flag: "-H", HasValue: true},
			{Flag: "--host", HasValue: true},
		},
	},

	// docker-compose as a separate executable
	"docker-compose": {
		BaseBehavior: model.BehaviorDynamicExecution,
		Subcommands: map[string]SubcommandDef{
			"up":      {Behavior: model.BehaviorDynamicExecution},
			"down":    {Behavior: model.BehaviorPersistenceModify},
			"build":   {Behavior: model.BehaviorFilesystemWrite},
			"pull":    {Behavior: model.BehaviorNetworkFetch},
			"push":    {Behavior: model.BehaviorNetworkFetch},
			"run":     {Behavior: model.BehaviorCommandExecution},
			"exec":    {Behavior: model.BehaviorCommandExecution},
			"start":   {Behavior: model.BehaviorCommandExecution},
			"stop":    {Behavior: model.BehaviorPersistenceModify},
			"restart": {Behavior: model.BehaviorPersistenceModify},
			"rm":      {Behavior: model.BehaviorFilesystemDelete},
			"create":  {Behavior: model.BehaviorCommandExecution},
			// Read-only
			"ps":      {},
			"logs":    {},
			"config":  {},
			"images":  {},
			"top":     {},
			"version": {},
			"port":    {},
			"events":  {},
		},
	},

	// ---------------------------------------------------------------
	// Cargo (Rust)
	// ---------------------------------------------------------------
	"cargo": {
		FallbackBehavior: model.BehaviorDynamicExecution, // cargo <custom> runs custom subcommands
		Subcommands: map[string]SubcommandDef{
			"build":   {Behavior: model.BehaviorFilesystemWrite},
			"check":   {Behavior: model.BehaviorFilesystemWrite},
			"clippy":  {Behavior: model.BehaviorFilesystemWrite},
			"test":    {Behavior: model.BehaviorCommandExecution},
			"bench":   {Behavior: model.BehaviorCommandExecution},
			"run":     {Behavior: model.BehaviorCommandExecution},
			"install": {Behavior: model.BehaviorNetworkFetch},
			"publish": {Behavior: model.BehaviorNetworkFetch},
			"fmt":     {Behavior: model.BehaviorFilesystemWrite},
			"clean":   {Behavior: model.BehaviorFilesystemDelete},
			"doc":     {Behavior: model.BehaviorFilesystemWrite},
			"update":  {Behavior: model.BehaviorNetworkFetch},
			"add":     {Behavior: model.BehaviorNetworkFetch},
			"remove":  {Behavior: model.BehaviorFilesystemWrite},
			"init":    {Behavior: model.BehaviorFilesystemWrite},
			"new":     {Behavior: model.BehaviorFilesystemWrite},
			"fix":     {Behavior: model.BehaviorFilesystemWrite},
			"fetch":   {Behavior: model.BehaviorNetworkFetch},
			"login":   {Behavior: model.BehaviorNetworkFetch},
			"logout":  {Behavior: model.BehaviorFilesystemWrite},
			"vendor":  {Behavior: model.BehaviorFilesystemWrite},
			// Read-only
			"tree":           {},
			"metadata":       {},
			"verify-project": {},
			"version":        {},
			"search":         {},
			"help":           {},
		},
	},

	// ---------------------------------------------------------------
	// npm
	// ---------------------------------------------------------------
	"npm": {
		FallbackBehavior: model.BehaviorDynamicExecution, // npm <script> runs package.json scripts
		Subcommands: map[string]SubcommandDef{
			"install":   {Behavior: model.BehaviorNetworkFetch},
			"i":         {Behavior: model.BehaviorNetworkFetch},
			"ci":        {Behavior: model.BehaviorNetworkFetch},
			"update":    {Behavior: model.BehaviorNetworkFetch},
			"run":       {Behavior: model.BehaviorDynamicExecution},
			"run-script": {Behavior: model.BehaviorDynamicExecution},
			"start":     {Behavior: model.BehaviorDynamicExecution},
			"test":      {Behavior: model.BehaviorCommandExecution},
			"build":     {Behavior: model.BehaviorFilesystemWrite},
			"publish":   {Behavior: model.BehaviorNetworkFetch},
			"init":      {Behavior: model.BehaviorFilesystemWrite},
			"uninstall": {Behavior: model.BehaviorFilesystemDelete},
			"prune":     {Behavior: model.BehaviorFilesystemDelete},
			"pack":      {Behavior: model.BehaviorFilesystemWrite},
			"link":      {Behavior: model.BehaviorFilesystemWrite},
			"exec":      {Behavior: model.BehaviorDynamicExecution},
			"cache":     {Behavior: model.BehaviorFilesystemWrite},
			"dedupe":    {Behavior: model.BehaviorFilesystemWrite},
			"rebuild":   {Behavior: model.BehaviorFilesystemWrite},
			// Read-only
			"list":     {},
			"ls":       {},
			"info":     {},
			"view":     {},
			"show":     {},
			"why":      {},
			"outdated": {},
			"audit":    {},
			"help":     {},
			"version":  {},
			"config":   {},
			"whoami":   {},
		},
	},

	// ---------------------------------------------------------------
	// yarn
	// ---------------------------------------------------------------
	"yarn": {
		// bare yarn = yarn install
		BaseBehavior:     model.BehaviorNetworkFetch,
		FallbackBehavior: model.BehaviorDynamicExecution, // yarn <script> runs package.json scripts
		Subcommands: map[string]SubcommandDef{
			"add":       {Behavior: model.BehaviorNetworkFetch},
			"install":   {Behavior: model.BehaviorNetworkFetch},
			"remove":    {Behavior: model.BehaviorFilesystemDelete},
			"run":       {Behavior: model.BehaviorDynamicExecution},
			"start":     {Behavior: model.BehaviorDynamicExecution},
			"dev":       {Behavior: model.BehaviorDynamicExecution},
			"serve":     {Behavior: model.BehaviorDynamicExecution},
			"test":      {Behavior: model.BehaviorCommandExecution},
			"build":     {Behavior: model.BehaviorFilesystemWrite},
			"publish":   {Behavior: model.BehaviorNetworkFetch},
			"init":      {Behavior: model.BehaviorFilesystemWrite},
			"link":      {Behavior: model.BehaviorFilesystemWrite},
			"unlink":    {Behavior: model.BehaviorFilesystemDelete},
			"pack":      {Behavior: model.BehaviorFilesystemWrite},
			"upgrade":   {Behavior: model.BehaviorNetworkFetch},
			"cache":     {Behavior: model.BehaviorFilesystemWrite},
			"global":    {Behavior: model.BehaviorNetworkFetch},
			"dlx":       {Behavior: model.BehaviorDynamicExecution},
			// Read-only
			"list":     {},
			"info":     {},
			"why":      {},
			"outdated": {},
			"audit":    {},
			"help":     {},
			"version":  {},
			"config":   {},
			"versions": {},
		},
	},

	// ---------------------------------------------------------------
	// npx — always fetches + executes
	// ---------------------------------------------------------------
	"npx": {
		BaseBehavior: model.BehaviorDynamicExecution,
	},

	// ---------------------------------------------------------------
	// bun
	// ---------------------------------------------------------------
	"bun": {
		Subcommands: map[string]SubcommandDef{
			"install": {Behavior: model.BehaviorNetworkFetch},
			"add":     {Behavior: model.BehaviorNetworkFetch},
			"remove":  {Behavior: model.BehaviorFilesystemDelete},
			"run":     {Behavior: model.BehaviorDynamicExecution},
			"test":    {Behavior: model.BehaviorCommandExecution},
			"build":   {Behavior: model.BehaviorFilesystemWrite},
			"init":    {Behavior: model.BehaviorFilesystemWrite},
			"create":  {Behavior: model.BehaviorNetworkFetch},
			"update":  {Behavior: model.BehaviorNetworkFetch},
			"link":    {Behavior: model.BehaviorFilesystemWrite},
			"pm":      {},
			"x":       {Behavior: model.BehaviorDynamicExecution},
			// Read-only
			"help":    {},
			"version": {},
		},
	},

	// ---------------------------------------------------------------
	// deno
	// ---------------------------------------------------------------
	"deno": {
		Subcommands: map[string]SubcommandDef{
			"run":     {Behavior: model.BehaviorCommandExecution},
			"test":    {Behavior: model.BehaviorCommandExecution},
			"bench":   {Behavior: model.BehaviorCommandExecution},
			"compile": {Behavior: model.BehaviorFilesystemWrite},
			"bundle":  {Behavior: model.BehaviorFilesystemWrite},
			"install": {Behavior: model.BehaviorNetworkFetch},
			"cache":   {Behavior: model.BehaviorNetworkFetch},
			"fmt":     {Behavior: model.BehaviorFilesystemWrite},
			"lint":    {},
			"check":   {},
			"info":    {},
			"doc":     {},
			"repl":    {Behavior: model.BehaviorDynamicExecution},
			"task":    {Behavior: model.BehaviorDynamicExecution},
			"init":    {Behavior: model.BehaviorFilesystemWrite},
			"upgrade": {Behavior: model.BehaviorNetworkFetch},
			// Read-only
			"help":    {},
			"version": {},
			"types":   {},
		},
	},

	// ---------------------------------------------------------------
	// kubectl
	// ---------------------------------------------------------------
	"kubectl": {
		FallbackBehavior: model.BehaviorNetworkFetch, // kubectl <plugin> talks to API server
		Subcommands: map[string]SubcommandDef{
			"get":            {Behavior: model.BehaviorNetworkFetch},
			"describe":       {Behavior: model.BehaviorNetworkFetch},
			"logs":           {Behavior: model.BehaviorNetworkFetch},
			"top":            {Behavior: model.BehaviorNetworkFetch},
			"apply":          {Behavior: model.BehaviorNetworkFetch},
			"create":         {Behavior: model.BehaviorNetworkFetch},
			"delete":         {Behavior: model.BehaviorNetworkFetch},
			"patch":          {Behavior: model.BehaviorNetworkFetch},
			"edit":           {Behavior: model.BehaviorNetworkFetch},
			"scale":          {Behavior: model.BehaviorNetworkFetch},
			"rollout":        {Behavior: model.BehaviorNetworkFetch},
			"autoscale":      {Behavior: model.BehaviorNetworkFetch},
			"label":          {Behavior: model.BehaviorNetworkFetch},
			"annotate":       {Behavior: model.BehaviorNetworkFetch},
			"exec":           {Behavior: model.BehaviorRemoteExecution},
			"run":            {Behavior: model.BehaviorRemoteExecution},
			"cp":             {Behavior: model.BehaviorRemoteExecution},
			"port-forward":   {Behavior: model.BehaviorNetworkFetch}, // CustomOps handles address extraction
			"config":         {Behavior: model.BehaviorFilesystemRead},
			"auth":           {Behavior: model.BehaviorFilesystemRead},
			"proxy":          {Behavior: model.BehaviorNetworkFetch},
			"attach":         {Behavior: model.BehaviorRemoteExecution},
			"debug":          {Behavior: model.BehaviorRemoteExecution},
			"cordon":         {Behavior: model.BehaviorNetworkFetch},
			"uncordon":       {Behavior: model.BehaviorNetworkFetch},
			"drain":          {Behavior: model.BehaviorNetworkFetch},
			"taint":          {Behavior: model.BehaviorNetworkFetch},
			"certificate":    {Behavior: model.BehaviorNetworkFetch},
			"wait":           {Behavior: model.BehaviorNetworkFetch},
			"replace":        {Behavior: model.BehaviorNetworkFetch},
			"set":            {Behavior: model.BehaviorNetworkFetch},
			"expose":         {Behavior: model.BehaviorNetworkFetch},
			// Read-only
			"api-resources": {},
			"api-versions":  {},
			"version":       {},
			"cluster-info":  {},
			"explain":       {},
			"diff":          {},
		},
		CustomOps: kubectlCustomOps,
		FlagPrefixes: []FlagPrefix{
			{Flag: "-n", HasValue: true},
			{Flag: "--namespace", HasValue: true},
			{Flag: "--context", HasValue: true},
			{Flag: "--kubeconfig", HasValue: true},
			{Flag: "-s", HasValue: true},
			{Flag: "--server", HasValue: true},
		},
	},

	// ---------------------------------------------------------------
	// pip
	// ---------------------------------------------------------------
	"pip": {
		Subcommands: map[string]SubcommandDef{
			"install":   {Behavior: model.BehaviorNetworkFetch},
			"download":  {Behavior: model.BehaviorNetworkFetch},
			"uninstall": {Behavior: model.BehaviorFilesystemDelete},
			"wheel":     {Behavior: model.BehaviorFilesystemWrite},
			"cache":     {Behavior: model.BehaviorFilesystemWrite},
			// Read-only
			"freeze":  {},
			"list":    {},
			"show":    {},
			"check":   {},
			"search":  {},
			"help":    {},
			"version": {},
			"config":  {},
			"debug":   {},
			"inspect": {},
			"index":   {},
		},
	},
	"pip3": {
		Subcommands: map[string]SubcommandDef{
			"install":   {Behavior: model.BehaviorNetworkFetch},
			"download":  {Behavior: model.BehaviorNetworkFetch},
			"uninstall": {Behavior: model.BehaviorFilesystemDelete},
			"wheel":     {Behavior: model.BehaviorFilesystemWrite},
			// Read-only
			"freeze":  {},
			"list":    {},
			"show":    {},
			"check":   {},
			"help":    {},
			"version": {},
		},
	},

	// ---------------------------------------------------------------
	// helm
	// ---------------------------------------------------------------
	"helm": {
		Subcommands: map[string]SubcommandDef{
			"install":   {Behavior: model.BehaviorNetworkFetch},
			"upgrade":   {Behavior: model.BehaviorNetworkFetch},
			"uninstall": {Behavior: model.BehaviorNetworkFetch},
			"rollback":  {Behavior: model.BehaviorNetworkFetch},
			"repo":      {Behavior: model.BehaviorNetworkFetch},
			"pull":      {Behavior: model.BehaviorNetworkFetch},
			"push":      {Behavior: model.BehaviorNetworkFetch},
			"package":   {Behavior: model.BehaviorFilesystemWrite},
			"template":  {Behavior: model.BehaviorFilesystemRead},
			"create":    {Behavior: model.BehaviorFilesystemWrite},
			"dependency": {Behavior: model.BehaviorNetworkFetch},
			"plugin":    {Behavior: model.BehaviorNetworkFetch},
			"registry":  {Behavior: model.BehaviorNetworkFetch},
			"test":      {Behavior: model.BehaviorNetworkFetch},
			// Read-only
			"list":    {},
			"status":  {},
			"get":     {},
			"show":    {},
			"search":  {},
			"history": {},
			"version": {},
			"env":     {},
			"lint":    {},
			"verify":  {},
		},
	},

	// ---------------------------------------------------------------
	// make — reads Makefile and executes arbitrary commands
	// ---------------------------------------------------------------
	"make": {
		BaseBehavior: model.BehaviorDynamicExecution,
	},

	// ---------------------------------------------------------------
	// brew (macOS/Linux package manager)
	// ---------------------------------------------------------------
	"brew": {
		Subcommands: map[string]SubcommandDef{
			"install":   {Behavior: model.BehaviorNetworkFetch},
			"uninstall": {Behavior: model.BehaviorFilesystemDelete},
			"upgrade":   {Behavior: model.BehaviorNetworkFetch},
			"update":    {Behavior: model.BehaviorNetworkFetch},
			"tap":       {Behavior: model.BehaviorNetworkFetch},
			"untap":     {Behavior: model.BehaviorFilesystemDelete},
			"link":      {Behavior: model.BehaviorFilesystemWrite},
			"unlink":    {Behavior: model.BehaviorFilesystemDelete},
			"cleanup":   {Behavior: model.BehaviorFilesystemDelete},
			"pin":       {Behavior: model.BehaviorFilesystemWrite},
			"unpin":     {Behavior: model.BehaviorFilesystemWrite},
			"services":  {Behavior: model.BehaviorPersistenceModify},
			// Read-only
			"list":     {},
			"info":     {},
			"search":   {},
			"doctor":   {},
			"config":   {},
			"deps":     {},
			"uses":     {},
			"outdated": {},
			"help":     {},
			"commands": {},
		},
	},

	// ---------------------------------------------------------------
	// gh (GitHub CLI)
	// ---------------------------------------------------------------
	"gh": {
		Subcommands: map[string]SubcommandDef{
			"pr":     {Behavior: model.BehaviorNetworkFetch},
			"issue":  {Behavior: model.BehaviorNetworkFetch},
			"repo":   {Behavior: model.BehaviorNetworkFetch},
			"run":    {Behavior: model.BehaviorNetworkFetch},
			"api":    {Behavior: model.BehaviorNetworkFetch},
			"auth":   {Behavior: model.BehaviorNetworkFetch},
			"release": {Behavior: model.BehaviorNetworkFetch},
			"gist":   {Behavior: model.BehaviorNetworkFetch},
			"ssh-key": {Behavior: model.BehaviorNetworkFetch},
			"gpg-key": {Behavior: model.BehaviorNetworkFetch},
			"codespace": {Behavior: model.BehaviorNetworkFetch},
			"extension": {Behavior: model.BehaviorNetworkFetch},
			// Read-only
			"status": {},
			"help":   {},
		},
	},

	// ---------------------------------------------------------------
	// aws CLI
	// ---------------------------------------------------------------
	"aws": {
		BaseBehavior:  model.BehaviorNetworkFetch,
		BaseNeedsEndpoint: false, // AWS CLI always talks to AWS APIs
	},

	// ---------------------------------------------------------------
	// gcloud
	// ---------------------------------------------------------------
	"gcloud": {
		BaseBehavior: model.BehaviorNetworkFetch,
	},

	// ---------------------------------------------------------------
	// terraform / pulumi (IaC)
	// ---------------------------------------------------------------
	"terraform": {
		Subcommands: map[string]SubcommandDef{
			"init":    {Behavior: model.BehaviorNetworkFetch},
			"plan":    {Behavior: model.BehaviorNetworkFetch},
			"apply":   {Behavior: model.BehaviorNetworkFetch},
			"destroy": {Behavior: model.BehaviorNetworkFetch},
			"import":  {Behavior: model.BehaviorNetworkFetch},
			"refresh": {Behavior: model.BehaviorNetworkFetch},
			"taint":   {Behavior: model.BehaviorFilesystemWrite},
			"untaint": {Behavior: model.BehaviorFilesystemWrite},
			"output":  {},
			"show":    {},
			"state":   {},
			"fmt":     {Behavior: model.BehaviorFilesystemWrite},
			"validate": {},
			"version": {},
			"help":    {},
		},
	},
	"pulumi": {
		Subcommands: map[string]SubcommandDef{
			"up":       {Behavior: model.BehaviorNetworkFetch},
			"destroy":  {Behavior: model.BehaviorNetworkFetch},
			"preview":  {Behavior: model.BehaviorNetworkFetch},
			"refresh":  {Behavior: model.BehaviorNetworkFetch},
			"new":      {Behavior: model.BehaviorNetworkFetch},
			"import":   {Behavior: model.BehaviorNetworkFetch},
			"cancel":   {Behavior: model.BehaviorNetworkFetch},
			"login":    {Behavior: model.BehaviorNetworkFetch},
			"logout":   {Behavior: model.BehaviorFilesystemWrite},
			"stack":    {Behavior: model.BehaviorNetworkFetch},
			"config":   {Behavior: model.BehaviorFilesystemWrite},
			// Read-only
			"version": {},
			"about":   {},
			"help":    {},
			"whoami":  {},
		},
	},

	// ---------------------------------------------------------------
	// zig
	// ---------------------------------------------------------------
	"zig": {
		Subcommands: map[string]SubcommandDef{
			"build":     {Behavior: model.BehaviorFilesystemWrite},
			"build-exe": {Behavior: model.BehaviorFilesystemWrite},
			"build-lib": {Behavior: model.BehaviorFilesystemWrite},
			"build-obj": {Behavior: model.BehaviorFilesystemWrite},
			"test":      {Behavior: model.BehaviorCommandExecution},
			"run":       {Behavior: model.BehaviorCommandExecution},
			"fmt":       {Behavior: model.BehaviorFilesystemWrite},
			"fetch":     {Behavior: model.BehaviorNetworkFetch},
			"init":      {Behavior: model.BehaviorFilesystemWrite},
			"cc":        {Behavior: model.BehaviorFilesystemWrite},
			"c++":       {Behavior: model.BehaviorFilesystemWrite},
			"translate-c": {Behavior: model.BehaviorFilesystemWrite},
			// Read-only
			"ast-check": {},
			"env":       {},
			"help":      {},
			"version":   {},
			"targets":   {},
			"libc":      {},
		},
	},

	// ---------------------------------------------------------------
	// gradle / mvn (JVM build tools)
	// ---------------------------------------------------------------
	"gradle": {
		BaseBehavior: model.BehaviorDynamicExecution,
	},
	"gradlew": {
		BaseBehavior: model.BehaviorDynamicExecution,
	},
	"./gradlew": {
		BaseBehavior: model.BehaviorDynamicExecution,
	},
	"mvn": {
		BaseBehavior: model.BehaviorDynamicExecution,
	},
	"./mvnw": {
		BaseBehavior: model.BehaviorDynamicExecution,
	},

	// ---------------------------------------------------------------
	// ollama
	// ---------------------------------------------------------------
	"ollama": {
		Subcommands: map[string]SubcommandDef{
			"run":    {Behavior: model.BehaviorCommandExecution},
			"pull":   {Behavior: model.BehaviorNetworkFetch},
			"push":   {Behavior: model.BehaviorNetworkFetch},
			"create": {Behavior: model.BehaviorFilesystemWrite},
			"rm":     {Behavior: model.BehaviorFilesystemDelete},
			"cp":     {Behavior: model.BehaviorFilesystemWrite},
			"serve":  {Behavior: model.BehaviorNetworkFetch},
			// Read-only
			"list":    {},
			"show":    {},
			"ps":      {},
			"help":    {},
			"version": {},
		},
	},

	// ---------------------------------------------------------------
	// fly / flyctl (Fly.io)
	// ---------------------------------------------------------------
	"fly": {
		BaseBehavior: model.BehaviorNetworkFetch,
	},
	"flyctl": {
		BaseBehavior: model.BehaviorNetworkFetch,
	},
}

// ---------------------------------------------------------------
// Custom operation builders (escape hatches for complex commands)
// ---------------------------------------------------------------

func goCustomOps(executable string, unit parse.Unit, args []parse.ArgRef, subcommand string) []model.Operation {
	switch subcommand {
	case "build":
		for i, arg := range args {
			if arg.Text == "-o" && i+1 < len(args) {
				return []model.Operation{{
					UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorFilesystemWrite),
					TargetValue: args[i+1].Text, Certain: true, Source: "semantic.registry.go.build",
				}}
			}
		}
		return []model.Operation{{
			UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorFilesystemWrite),
			Certain: true, Source: "semantic.registry.go.build",
		}}

	case "install":
		for _, arg := range args {
			if strings.HasPrefix(arg.Text, "-") {
				continue
			}
			if looksRemoteGoPackage(arg.Text) {
				return []model.Operation{
					{UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch), TargetValue: arg.Text, Certain: true, Source: "semantic.registry.go.install_remote"},
					{UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorFilesystemWrite), TargetValue: arg.Text, Certain: true, Source: "semantic.registry.go.install_remote"},
				}
			}
			return []model.Operation{{
				UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorFilesystemWrite),
				TargetValue: arg.Text, Certain: true, Source: "semantic.registry.go.install_local",
			}}
		}
		return []model.Operation{{
			UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorFilesystemWrite),
			Certain: true, Source: "semantic.registry.go.install_local",
		}}

	case "run":
		target := ""
		for _, arg := range args {
			if !strings.HasPrefix(arg.Text, "-") {
				target = arg.Text
				break
			}
		}
		return []model.Operation{{
			UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorCommandExecution),
			TargetValue: target, Certain: true, Source: "semantic.registry.go.run",
		}}

	case "get":
		target := ""
		for _, arg := range args {
			if !strings.HasPrefix(arg.Text, "-") {
				target = arg.Text
				break
			}
		}
		return []model.Operation{{
			UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch),
			TargetValue: target, Certain: true, Source: "semantic.registry.go.get",
		}}

	case "env":
		return []model.Operation{{
			UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorFilesystemRead),
			TargetValue: "go_environment", Certain: true, Source: "semantic.registry.go.env",
		}}

	case "generate":
		return []model.Operation{{
			UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorDynamicExecution),
			Certain: true, Source: "semantic.registry.go.generate",
		}}

	case "clean":
		return []model.Operation{{
			UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorFilesystemDelete),
			Certain: true, Source: "semantic.registry.go.clean",
		}}

	case "fmt":
		return []model.Operation{{
			UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorFilesystemWrite),
			Certain: true, Source: "semantic.registry.go.fmt",
		}}

	case "test":
		return []model.Operation{{
			UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorCommandExecution),
			Certain: true, Source: "semantic.registry.go.test",
		}}

	case "mod":
		if len(args) == 0 {
			return nil
		}
		modSub := args[0].Text
		switch modSub {
		case "tidy", "download":
			return []model.Operation{{
				UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch),
				Certain: true, Source: "semantic.registry.go.mod_" + modSub,
			}}
		case "init", "edit":
			return []model.Operation{{
				UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorFilesystemWrite),
				Certain: true, Source: "semantic.registry.go.mod_" + modSub,
			}}
		case "graph", "why", "verify":
			return nil // benign
		default:
			return nil
		}

	case "work":
		if len(args) == 0 {
			return nil
		}
		switch args[0].Text {
		case "sync":
			return []model.Operation{{
				UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch),
				Certain: true, Source: "semantic.registry.go.work_sync",
			}}
		case "init", "edit", "use":
			return []model.Operation{{
				UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorFilesystemWrite),
				Certain: true, Source: "semantic.registry.go.work_" + args[0].Text,
			}}
		default:
			return nil
		}

	case "tool":
		if len(args) == 0 {
			return nil // bare "go tool" — benign (lists tools)
		}
		toolName := args[0].Text
		switch toolName {
		case "pprof":
			// go tool pprof http://... → network_fetch
			for _, arg := range args[1:] {
				if strings.HasPrefix(arg.Text, "http://") || strings.HasPrefix(arg.Text, "https://") {
					return []model.Operation{{
						UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch),
						TargetValue: arg.Text, Certain: true, Source: "semantic.registry.go.tool_pprof",
					}}
				}
			}
			// go tool pprof <file> → filesystem_read
			for _, arg := range args[1:] {
				if !strings.HasPrefix(arg.Text, "-") {
					return []model.Operation{{
						UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorFilesystemRead),
						TargetValue: arg.Text, Certain: true, Source: "semantic.registry.go.tool_pprof",
					}}
				}
			}
			return nil
		case "cover":
			return []model.Operation{{
				UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorFilesystemRead),
				Certain: true, Source: "semantic.registry.go.tool_cover",
			}}
		case "trace":
			return []model.Operation{{
				UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorFilesystemRead),
				Certain: true, Source: "semantic.registry.go.tool_trace",
			}}
		default:
			// Unknown tool — treat as benign (most go tools are read-only)
			return nil
		}
	}

	return nil // fall through to declarative
}

func gitCustomOps(executable string, unit parse.Unit, args []parse.ArgRef, subcommand string) []model.Operation {
	switch subcommand {
	case "clone":
		for _, arg := range args {
			if isURL(arg.Text) || looksGitRemote(arg.Text) {
				return []model.Operation{{
					UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch),
					TargetValue: arg.Text, Certain: true, Source: "semantic.registry.git.clone",
				}}
			}
		}
		return nil // no URL found — declarative will handle

	case "fetch", "pull":
		for _, arg := range args {
			if isURL(arg.Text) || looksGitRemote(arg.Text) {
				return []model.Operation{{
					UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch),
					TargetValue: arg.Text, Certain: true, Source: "semantic.registry.git." + subcommand,
				}}
			}
		}
		// No explicit remote — implicit origin. Still a network op.
		return []model.Operation{{
			UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch),
			Certain: true, Source: "semantic.registry.git." + subcommand,
		}}

	case "push":
		for _, arg := range args {
			if isURL(arg.Text) || looksGitRemote(arg.Text) {
				return []model.Operation{{
					UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch),
					TargetValue: arg.Text, Certain: true, Source: "semantic.registry.git.push",
				}}
			}
		}
		// No explicit remote — implicit origin. Still a network op.
		return []model.Operation{{
			UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch),
			Certain: true, Source: "semantic.registry.git.push",
		}}

	case "remote":
		if len(args) >= 3 && args[0].Text == "add" {
			return []model.Operation{{
				UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch),
				TargetValue: args[2].Text, Certain: true, Source: "semantic.registry.git.remote_add",
			}}
		}
		return nil // fall through to declarative (persistence_modify)

	case "submodule":
		for _, arg := range args {
			if isURL(arg.Text) || looksGitRemote(arg.Text) {
				return []model.Operation{{
					UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch),
					TargetValue: arg.Text, Certain: true, Source: "semantic.registry.git.submodule",
				}}
			}
		}
		return []model.Operation{{
			UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch),
			Certain: true, Source: "semantic.registry.git.submodule",
		}}
	}

	return nil // fall through to declarative
}

func kubectlCustomOps(executable string, unit parse.Unit, args []parse.ArgRef, subcommand string) []model.Operation {
	if subcommand != "port-forward" {
		return nil // fall through to declarative
	}

	// Extract address and port from port-forward args
	address := "127.0.0.1"
	for j := 0; j < len(args); j++ {
		if args[j].Text == "--address" && j+1 < len(args) {
			address = args[j+1].Text
			j++
		}
	}
	for _, arg := range args {
		if arg.Text == "--address" {
			continue
		}
		if strings.Contains(arg.Text, ":") && !strings.Contains(arg.Text, "/") && !strings.HasPrefix(arg.Text, "--") {
			localPort := strings.SplitN(arg.Text, ":", 2)[0]
			return []model.Operation{{
				UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch),
				TargetValue: address + ":" + localPort, Certain: true, Source: "semantic.registry.kubectl.port_forward",
			}}
		}
	}
	return []model.Operation{{
		UnitID: unit.ID, Executable: executable, Kind: string(model.BehaviorNetworkFetch),
		Certain: true, Source: "semantic.registry.kubectl.port_forward",
	}}
}

// ---------------------------------------------------------------
// Helper functions (duplicated from semantic package to avoid import cycle)
// ---------------------------------------------------------------

func looksRemoteGoPackage(s string) bool {
	return strings.Contains(s, ".") && strings.Contains(s, "/") && !strings.HasPrefix(s, ".") && !strings.HasPrefix(s, "/")
}

func isURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "ftp://")
}

func looksGitRemote(s string) bool {
	// git@github.com:user/repo.git or similar
	if strings.Contains(s, "@") && strings.Contains(s, ":") && !strings.HasPrefix(s, "-") {
		return true
	}
	// github.com/user/repo or similar
	if strings.Contains(s, ".") && strings.Contains(s, "/") && !strings.HasPrefix(s, "-") && !strings.HasPrefix(s, ".") && !strings.HasPrefix(s, "/") {
		return true
	}
	return false
}
