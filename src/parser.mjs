/**
 * NginxGuard — Zero-Dependency Line-Accurate Nginx Nested-Block AST Parser
 * Pure ESM, zero runtime dependencies, zero Node-only imports (runs identically in Node 20+ & browsers).
 */

/**
 * Tokenize Nginx configuration text preserving exact 1-based line numbers,
 * comments (# ...), single/double-quoted strings, and structural delimiters ({ } ;).
 */
export function tokenizeNginx(source) {
  const text = String(source || '').replace(/\r\n/g, '\n');
  const tokens = [];
  let i = 0;
  let line = 1;

  while (i < text.length) {
    const ch = text[i];

    if (ch === '\n') {
      line += 1;
      i += 1;
      continue;
    }

    if (ch === ' ' || ch === '\t' || ch === '\r') {
      i += 1;
      continue;
    }

    // Comment until end of line
    if (ch === '#') {
      while (i < text.length && text[i] !== '\n') i += 1;
      continue;
    }

    if (ch === '{' || ch === '}' || ch === ';') {
      tokens.push({ type: ch, value: ch, line });
      i += 1;
      continue;
    }

    // Single or double quoted string
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const startLine = line;
      let val = '';
      i += 1;
      while (i < text.length) {
        const cur = text[i];
        if (cur === '\\' && i + 1 < text.length) {
          val += text[i + 1];
          if (text[i + 1] === '\n') line += 1;
          i += 2;
          continue;
        }
        if (cur === quote) {
          i += 1;
          break;
        }
        if (cur === '\n') line += 1;
        val += cur;
        i += 1;
      }
      tokens.push({ type: 'word', value: val, quoted: true, quote, line: startLine });
      continue;
    }

    // Bare word (handles regex literals like ~ /\.(?!well-known) and ${var} safely without splitting braces inside regex unless standalone)
    const startLine = line;
    let val = '';
    while (i < text.length) {
      const cur = text[i];
      if (cur === ' ' || cur === '\t' || cur === '\r' || cur === '\n' || cur === ';' || cur === '#') {
        break;
      }
      if (cur === '{' || cur === '}') {
        // Allow ${var} or regex quantifier {1,3} inside word; stop on block delimiter
        if (cur === '{' && (val.endsWith('$') || /\\[a-zA-Z]|\]|\)/.test(val.slice(-2)))) {
          val += cur;
          i += 1;
          while (i < text.length && text[i] !== '}' && text[i] !== '\n') {
            val += text[i++];
          }
          if (i < text.length && text[i] === '}') {
            val += text[i++];
          }
          continue;
        }
        break;
      }
      if (cur === '\\' && i + 1 < text.length && text[i + 1] !== '\n') {
        val += cur + text[i + 1];
        i += 2;
        continue;
      }
      val += cur;
      i += 1;
    }
    if (val.length > 0) {
      tokens.push({ type: 'word', value: val, quoted: false, line: startLine });
    }
  }

  return tokens;
}

/**
 * Parse Nginx tokens into a nested AST of directives and blocks with parent scope tracking.
 */
export function parseNginxConfig(source) {
  const tokens = tokenizeNginx(source);
  let idx = 0;

  function parseBlock(parentPath) {
    const directives = [];
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.type === '}') {
        idx += 1;
        break;
      }
      if (tok.type === ';') {
        idx += 1;
        continue;
      }
      if (tok.type !== 'word') {
        idx += 1;
        continue;
      }

      const name = tok.value;
      const startLine = tok.line;
      idx += 1;

      const args = [];
      while (idx < tokens.length && tokens[idx].type === 'word') {
        args.push(tokens[idx].value);
        idx += 1;
      }

      const rawArgs = args.join(' ');
      const scopeLabel = args.length ? `${name} ${rawArgs}` : name;

      if (idx < tokens.length && tokens[idx].type === '{') {
        idx += 1; // consume '{'
        const blockPath = [...parentPath, scopeLabel];
        const children = parseBlock(blockPath);
        directives.push({
          type: 'block',
          name: name.toLowerCase(),
          rawName: name,
          args,
          rawArgs,
          line: startLine,
          scopePath: parentPath,
          children,
        });
      } else {
        if (idx < tokens.length && tokens[idx].type === ';') {
          idx += 1; // consume ';'
        }
        directives.push({
          type: 'directive',
          name: name.toLowerCase(),
          rawName: name,
          args,
          rawArgs,
          line: startLine,
          scopePath: parentPath,
          children: null,
        });
      }
    }
    return directives;
  }

  const children = parseBlock(['root']);
  return {
    type: 'root',
    name: 'root',
    line: 1,
    scopePath: [],
    children,
  };
}

/**
 * Walk every node in an Nginx AST depth-first, passing parent block chain.
 */
export function walkNginxAst(root, visitor) {
  function visit(node, ancestors) {
    visitor(node, ancestors);
    if (Array.isArray(node.children)) {
      const nextAncestors = [...ancestors, node];
      for (const child of node.children) {
        visit(child, nextAncestors);
      }
    }
  }
  visit(root, []);
}
