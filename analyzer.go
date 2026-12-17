package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Rule IDs emitted by the analyzer.
const (
	RuleStubVerify      = "WSA001"
	RuleBrokenBitmask   = "WSA002"
	RuleUnusedAddrParam = "WSA003"
)

// Severity levels for findings.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
)

// Finding represents a single cryptographic verification anti-pattern detected in Go source.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Severity Severity `json:"severity"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Column   int      `json:"column"`
	Function string   `json:"function,omitempty"`
	Message  string   `json:"message"`
	Snippet  string   `json:"snippet,omitempty"`
}

// ScanConfig controls how ScanPath walks and analyzes Go files.
type ScanConfig struct {
	IncludeTests bool
}

// ScanResult aggregates all findings and scan metadata.
type ScanResult struct {
	Target       string    `json:"target"`
	FilesScanned int       `json:"files_scanned"`
	Findings     []Finding `json:"findings"`
}

// ScanPath recursively analyzes a Go file or directory tree.
func ScanPath(root string, cfg ScanConfig) (ScanResult, error) {
	result := ScanResult{
		Target:   root,
		Findings: []Finding{},
	}

	info, err := os.Stat(root)
	if err != nil {
		return result, fmt.Errorf("stat %q: %w", root, err)
	}

	var files []string
	if !info.IsDir() {
		if strings.HasSuffix(root, ".go") {
			files = append(files, root)
		}
	} else {
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "vendor" || name == "node_modules" || name == "testdata" {
					if path != root {
						return filepath.SkipDir
					}
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			if !cfg.IncludeTests && strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			files = append(files, path)
			return nil
		})
		if err != nil {
			return result, fmt.Errorf("walk %q: %w", root, err)
		}
	}

	sort.Strings(files)
	fset := token.NewFileSet()
	for _, filePath := range files {
		src, err := os.ReadFile(filePath)
		if err != nil {
			return result, fmt.Errorf("read %q: %w", filePath, err)
		}
		fileFindings, err := AnalyzeSource(fset, filePath, src)
		if err != nil {
			return result, fmt.Errorf("parse %q: %w", filePath, err)
		}
		result.FilesScanned++
		result.Findings = append(result.Findings, fileFindings...)
	}

	sort.Slice(result.Findings, func(i, j int) bool {
		if result.Findings[i].File != result.Findings[j].File {
			return result.Findings[i].File < result.Findings[j].File
		}
		if result.Findings[i].Line != result.Findings[j].Line {
			return result.Findings[i].Line < result.Findings[j].Line
		}
		return result.Findings[i].RuleID < result.Findings[j].RuleID
	})

	return result, nil
}

// AnalyzeSource parses Go source bytes and runs all security rules.
func AnalyzeSource(fset *token.FileSet, filename string, src []byte) ([]Finding, error) {
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, err
	}

	lines := strings.Split(string(src), "\n")
	var findings []Finding

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}

		fnName := funcDisplayName(fn)

		if isVerifyFunc(fn.Name.Name) {
			findings = append(findings, checkStubVerify(fset, file, fn, fnName, lines)...)
			findings = append(findings, checkUnusedAddressParam(fset, fn, fnName, lines)...)
		}

		findings = append(findings, checkBrokenBitmask(fset, fn.Body, fnName, lines)...)
	}

	return findings, nil
}

func isVerifyFunc(name string) bool {
	return strings.HasPrefix(name, "Verify")
}

func funcDisplayName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	recvType := exprString(fn.Recv.List[0].Type)
	return fmt.Sprintf("(%s).%s", recvType, fn.Name.Name)
}

func exprString(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return "*" + exprString(t.X)
	case *ast.SelectorExpr:
		return exprString(t.X) + "." + t.Sel.Name
	case *ast.IndexExpr:
		return exprString(t.X) + "[...]"
	default:
		return "recv"
	}
}

func lineSnippet(lines []string, line int) string {
	if line <= 0 || line > len(lines) {
		return ""
	}
	return strings.TrimSpace(lines[line-1])
}

// checkStubVerify implements WSA001:
// detects `// todo` comments inside Verify* functions or trivial stub `return nil` / `return true, nil` bodies.
func checkStubVerify(fset *token.FileSet, file *ast.File, fn *ast.FuncDecl, fnName string, lines []string) []Finding {
	var findings []Finding
	bodyStart := fn.Body.Pos()
	bodyEnd := fn.Body.End()

	hasTodoComment := false
	for _, cg := range file.Comments {
		if cg.Pos() < bodyStart || cg.End() > bodyEnd {
			continue
		}
		for _, c := range cg.List {
			if containsTodoMarker(c.Text) {
				pos := fset.Position(c.Pos())
				findings = append(findings, Finding{
					RuleID:   RuleStubVerify,
					Severity: SeverityCritical,
					File:     pos.Filename,
					Line:     pos.Line,
					Column:   pos.Column,
					Function: fnName,
					Message:  fmt.Sprintf("Verify function %s contains TODO/stub marker; verification may be bypassed", fnName),
					Snippet:  lineSnippet(lines, pos.Line),
				})
				hasTodoComment = true
			}
		}
	}

	if !hasTodoComment && isStubReturnBody(fn.Body) {
		retPos := fn.Body.List[0].Pos()
		pos := fset.Position(retPos)
		findings = append(findings, Finding{
			RuleID:   RuleStubVerify,
			Severity: SeverityCritical,
			File:     pos.Filename,
			Line:     pos.Line,
			Column:   pos.Column,
			Function: fnName,
			Message:  fmt.Sprintf("Verify function %s unconditionally returns stub success/nil without verification logic", fnName),
			Snippet:  lineSnippet(lines, pos.Line),
		})
	}

	return findings
}

func containsTodoMarker(commentText string) bool {
	lower := strings.ToLower(commentText)
	// Strip comment delimiters and check for standalone todo / fixme markers.
	cleaned := strings.NewReplacer("//", " ", "/*", " ", "*/", " ", ":", " ", "-", " ").Replace(lower)
	for _, tok := range strings.Fields(cleaned) {
		if tok == "todo" || tok == "fixme" {
			return true
		}
	}
	return false
}

func isStubReturnBody(body *ast.BlockStmt) bool {
	if len(body.List) == 0 {
		return true
	}
	if len(body.List) != 1 {
		return false
	}
	ret, ok := body.List[0].(*ast.ReturnStmt)
	if !ok {
		return false
	}
	if len(ret.Results) == 0 {
		return true
	}
	// Match `return nil`, `return true`, `return true, nil`, `return false, nil`, etc.
	// Any direct return of only nil/bool literals with zero preceding statements is a stub.
	for _, r := range ret.Results {
		ident, ok := r.(*ast.Ident)
		if !ok {
			return false
		}
		if ident.Name != "nil" && ident.Name != "true" && ident.Name != "false" {
			return false
		}
	}
	return true
}

// checkBrokenBitmask implements WSA002:
// detects `(x & mask) == 1` or `(x & mask) != 1` where mask is not literal 1 (broken bitmask check for bits > 0 / bit < 7).
func checkBrokenBitmask(fset *token.FileSet, body *ast.BlockStmt, fnName string, lines []string) []Finding {
	var findings []Finding

	ast.Inspect(body, func(n ast.Node) bool {
		bin, ok := n.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		if bin.Op != token.EQL && bin.Op != token.NEQ {
			return true
		}

		var bitAnd *ast.BinaryExpr
		var cmpLit *ast.BasicLit

		if andExpr, ok := unwrapParens(bin.X).(*ast.BinaryExpr); ok && andExpr.Op == token.AND {
			if lit, ok := unwrapParens(bin.Y).(*ast.BasicLit); ok {
				bitAnd = andExpr
				cmpLit = lit
			}
		} else if andExpr, ok := unwrapParens(bin.Y).(*ast.BinaryExpr); ok && andExpr.Op == token.AND {
			if lit, ok := unwrapParens(bin.X).(*ast.BasicLit); ok {
				bitAnd = andExpr
				cmpLit = lit
			}
		}

		if bitAnd == nil || cmpLit == nil {
			return true
		}
		if cmpLit.Kind != token.INT || !isIntLiteralOne(cmpLit.Value) {
			return true
		}
		// Allow explicit LSB check `(x & 1) == 1` / `(x >> k) & 1 == 1`.
		if isLiteralOneExpr(bitAnd.X) || isLiteralOneExpr(bitAnd.Y) {
			return true
		}

		pos := fset.Position(bin.Pos())
		findings = append(findings, Finding{
			RuleID:   RuleBrokenBitmask,
			Severity: SeverityHigh,
			File:     pos.Filename,
			Line:     pos.Line,
			Column:   pos.Column,
			Function: fnName,
			Message:  fmt.Sprintf("Bitwise mask compared against %s 1 instead of != 0 / == 0; fails for any non-LSB bit (e.g. bit < 7 in MSB-first bitmaps)", bin.Op),
			Snippet:  lineSnippet(lines, pos.Line),
		})
		return true
	})

	return findings
}

func unwrapParens(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

func isLiteralOneExpr(expr ast.Expr) bool {
	lit, ok := unwrapParens(expr).(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return false
	}
	return isIntLiteralOne(lit.Value)
}

func isIntLiteralOne(v string) bool {
	switch strings.ToLower(v) {
	case "1", "0x1", "0x01", "0b1", "0b01", "01", "0o1":
		return true
	default:
		return false
	}
}

// checkUnusedAddressParam implements WSA003:
// detects Verify* functions accepting an address/addr parameter that is never referenced in the body.
func checkUnusedAddressParam(fset *token.FileSet, fn *ast.FuncDecl, fnName string, lines []string) []Finding {
	if fn.Type.Params == nil {
		return nil
	}

	var addrParams []*ast.Ident
	for _, field := range fn.Type.Params.List {
		for _, ident := range field.Names {
			if ident.Name == "_" {
				continue
			}
			if isAddressParamName(ident.Name) {
				addrParams = append(addrParams, ident)
			}
		}
	}
	if len(addrParams) == 0 {
		return nil
	}

	var findings []Finding
	for _, param := range addrParams {
		if !isIdentUsedInBody(fn.Body, param) {
			pos := fset.Position(param.Pos())
			findings = append(findings, Finding{
				RuleID:   RuleUnusedAddrParam,
				Severity: SeverityCritical,
				File:     pos.Filename,
				Line:     pos.Line,
				Column:   pos.Column,
				Function: fnName,
				Message:  fmt.Sprintf("Verify function %s accepts address parameter %q that is never referenced in body (missing pubkey-to-address binding)", fnName, param.Name),
				Snippet:  lineSnippet(lines, pos.Line),
			})
		}
	}

	return findings
}

func isAddressParamName(name string) bool {
	lower := strings.ToLower(name)
	return lower == "addr" ||
		lower == "address" ||
		strings.HasSuffix(lower, "addr") ||
		strings.HasSuffix(lower, "address") ||
		strings.HasPrefix(lower, "addr") ||
		strings.HasPrefix(lower, "address")
}

func isIdentUsedInBody(body *ast.BlockStmt, param *ast.Ident) bool {
	used := false

	// Collect blank assignments (`_ = param`) so linter-silencing discards do not count as real usage.
	blankDiscards := make(map[*ast.Ident]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || assign.Tok != token.ASSIGN {
			return true
		}
		if len(assign.Lhs) == len(assign.Rhs) {
			for i, lhs := range assign.Lhs {
				lhsIdent, ok1 := lhs.(*ast.Ident)
				rhsIdent, ok2 := unwrapParens(assign.Rhs[i]).(*ast.Ident)
				if ok1 && ok2 && lhsIdent.Name == "_" && rhsIdent.Name == param.Name {
					blankDiscards[rhsIdent] = true
				}
			}
		}
		return true
	})

	var walk func(node ast.Node)
	walk = func(node ast.Node) {
		if node == nil || used {
			return
		}
		switch n := node.(type) {
		case *ast.SelectorExpr:
			// Inspect receiver X, but never count field/method name Sel.
			walk(n.X)
		case *ast.KeyValueExpr:
			// In struct literals `{addr: val}`, Key is a field name, not a variable reference.
			walk(n.Value)
		case *ast.Ident:
			if n.Name != param.Name || blankDiscards[n] {
				return
			}
			// If parser resolved both objects, confirm they refer to the same parameter object
			// so a shadowed local variable with the same name doesn't mask an unused param.
			if param.Obj != nil && n.Obj != nil {
				if n.Obj == param.Obj {
					used = true
				}
				return
			}
			used = true
		default:
			ast.Inspect(n, func(child ast.Node) bool {
				if child == n || used {
					return child == n
				}
				walk(child)
				return false
			})
		}
	}

	walk(body)
	return used
}
