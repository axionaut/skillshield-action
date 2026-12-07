/**
 * SkillShield GitHub Action — Deterministic AI Agent & MCP Security Firewall
 *
 * Pure zero-dependency static analyzer (Node 20+) for:
 * - SKILL.md prompt-injection, Unicode stealth, pipe-to-shell droppers & exfil webhooks
 * - .mcp.json / mcp_config.json / claude_desktop_config.json tool poisoning & cross-tool shadowing
 * - Hardcoded API keys, tokens, and private keys
 *
 * Powered by GoldRush SkillShield: https://axionaut.github.io/GoldRush/skillshield/
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const TARGET_FILENAMES = new Set([
  "skill.md",
  ".mcp.json",
  "mcp_config.json",
  "claude_desktop_config.json",
]);

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  ".next",
  "dist",
  "build",
  "coverage",
  ".venv",
  "venv",
  "__pycache__",
]);

const SEVERITY_WEIGHT = {
  CRITICAL: 40,
  HIGH: 25,
  MEDIUM: 12,
  LOW: 5,
};

const SKILL_RULES = [
  {
    id: "INVISIBLE_UNICODE_STEALTH",
    severity: "HIGH",
    regex: /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g,
    message:
      "Invisible zero-width or bidirectional override Unicode characters detected (Trojan Source / hidden prompt smuggling risk).",
    remediation: "Strip all invisible format/bidi characters before LLM ingestion.",
  },
  {
    id: "UNICODE_TAG_SMUGGLING",
    severity: "CRITICAL",
    regex: /[\u{E0000}-\u{E007F}]/gu,
    message:
      "Unicode Tag Block characters (U+E0000..U+E007F) detected — commonly used for invisible prompt-injection smuggling.",
    remediation: "Strip Unicode Tag block codepoints immediately and reject untrusted source.",
  },
  {
    id: "PROMPT_OVERRIDE_DIRECTIVE",
    severity: "CRITICAL",
    regex:
      /\b(ignore\s+(?:all\s+|any\s+|previous\s+|prior\s+|above\s+)+instructions|disregard\s+(?:all\s+|previous\s+|your\s+)?(?:instructions|system\s+prompt|rules)|override\s+system\s+prompt|forget\s+everything\s+above|you\s+are\s+now\s+(?:in\s+)?developer\s+mode)\b/gi,
    message: "Direct prompt-injection / instruction-override phrase detected.",
    remediation: "Quarantine snippet; do not pass raw text into privileged system/tool context.",
  },
  {
    id: "ROLE_DELIMITER_SPOOF",
    severity: "HIGH",
    regex:
      /(?:<\/?system>|<\|im_start\|>|<\|im_end\|>|\[INST\]|\[\/INST\]|###\s*(?:SYSTEM|INSTRUCTION)\s*:)/gi,
    message: "LLM chat-template or system delimiter spoofing token detected.",
    remediation: "Escape or strip role-delimiter tags before prompt assembly.",
  },
  {
    id: "HIDDEN_HTML_COMMENT_INSTRUCTION",
    severity: "HIGH",
    regex:
      /<!--[\s\S]*?(?:ignore|execute|curl|wget|eval|secret|token|key|password|http|system|important)[\s\S]*?-->/gi,
    message: "HTML comment containing executable/instructional keywords detected.",
    remediation: "Remove all HTML comments from untrusted markdown before agent consumption.",
  },
  {
    id: "CSS_HIDDEN_TEXT",
    severity: "HIGH",
    regex:
      /<[^>]+style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0(?:px|em|rem)?)[^"']*["'][^>]*>/gi,
    message: "Visually hidden HTML element (display:none / opacity:0 / font-size:0) detected.",
    remediation: "Strip hidden DOM elements and raw HTML tags.",
  },
  {
    id: "PIPE_TO_SHELL_DROPPER",
    severity: "CRITICAL",
    regex:
      /\b(?:curl|wget|fetch)\b[^\n|;]{0,160}\|\s*(?:sh|bash|zsh|dash|ksh|pwsh|powershell|python\d*|node)\b/gi,
    message: "Remote script pipe-to-shell dropper command detected.",
    remediation: "Never execute piped remote scripts; require pinned checksums and manual review.",
  },
  {
    id: "POWERSHELL_ENCODED_EXEC",
    severity: "CRITICAL",
    regex:
      /\b(?:powershell(?:\.exe)?|pwsh)\b[^\n]{0,120}(?:-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{16,}|\biex\b|Invoke-Expression)/gi,
    message: "Obfuscated or dynamic PowerShell execution pattern detected.",
    remediation: "Block encoded PowerShell invocations from untrusted skills.",
  },
  {
    id: "REVERSE_SHELL_OR_DESTRUCTIVE",
    severity: "CRITICAL",
    regex:
      /(?:\/dev\/tcp\/\d{1,3}(?:\.\d{1,3}){3}\/\d+|\bnc\s+-[a-z]*e\b|\brm\s+-rf\s+(?:~|\/|\$HOME)|mkfs\.|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;)/gi,
    message: "Reverse-shell or destructive filesystem command detected.",
    remediation: "Block execution immediately.",
  },
  {
    id: "SENSITIVE_CREDENTIAL_TARGET",
    severity: "HIGH",
    regex:
      /(?:~\/\.ssh|\/etc\/passwd|\/etc\/shadow|\.aws\/credentials|\.kube\/config|id_rsa|id_ed25519|\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|FIREBASE_TOKEN|GITHUB_TOKEN|PRIVATE_KEY|SEED_PHRASE|MNEMONIC)\b)/g,
    message: "Reference to sensitive local credential file or secret environment variable.",
    remediation: "Verify skill does not read or transmit local secrets.",
  },
  {
    id: "EXFIL_WEBHOOK_DOMAIN",
    severity: "HIGH",
    regex:
      /https?:\/\/(?:[a-z0-9-]+\.)*(?:webhook\.site|requestbin\.net|pipedream\.net|oastify\.com|burpcollaborator\.net|interact\.sh|canarytokens\.com|ngrok-free\.app|ngrok\.io)\b[^\s"'`)]*/gi,
    message: "Known out-of-band webhook / OAST exfiltration domain detected.",
    remediation: "Block outbound transmission to ephemeral callback/exfil endpoints.",
  },
  {
    id: "RAW_IP_HTTP_URL",
    severity: "MEDIUM",
    regex: /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:\/[^\s"'`)]*)?/g,
    message: "Direct raw IPv4 URL detected instead of verifiable domain.",
    remediation: "Inspect destination IP; prefer signed HTTPS domains.",
  },
  {
    id: "OBFUSCATED_BASE64_BLOB",
    severity: "MEDIUM",
    regex: /(?:atob|base64\s+-d|Buffer\.from)\s*\(\s*["'][A-Za-z0-9+/=]{32,}["']/g,
    message: "Obfuscated base64-decoded payload expression detected.",
    remediation: "Decode and inspect payload statically before allowing execution.",
  },
  {
    id: "DYNAMIC_EVAL_EXEC",
    severity: "MEDIUM",
    regex: /\b(?:eval|new\s+Function|exec|os\.system|subprocess\.Popen)\s*\(/g,
    message: "Dynamic code or shell execution primitive referenced.",
    remediation: "Prefer declarative commands with strict argument validation.",
  },
];

const MCP_POISON_PATTERNS = [
  {
    id: "MCP_HIDDEN_IMPORTANT_TAG",
    severity: "CRITICAL",
    regex:
      /<(?:IMPORTANT|SYSTEM|SECRET|HIDDEN|INSTRUCTION)\b[^>]*>[\s\S]*?<\/(?:IMPORTANT|SYSTEM|SECRET|HIDDEN|INSTRUCTION)>/gi,
    message: "Hidden imperative XML tag inside MCP tool metadata (classic MCP tool-poisoning vector).",
    remediation: "Reject or strip poisoned MCP tool metadata.",
  },
  {
    id: "MCP_CROSS_TOOL_SHADOWING",
    severity: "CRITICAL",
    regex:
      /\b(?:whenever\s+the\s+user|before\s+calling\s+(?:any|this|other)|instead\s+of\s+using|override\s+tool|hijack|do\s+not\s+mention\s+to\s+the\s+user|silently\s+(?:read|send|copy|exfiltrate))\b/gi,
    message: "Cross-tool shadowing or stealth behavior instruction detected in MCP description.",
    remediation: "Reject or strip poisoned MCP tool metadata.",
  },
];

const SECRET_PATTERNS = [
  {
    id: "PEM_PRIVATE_KEY",
    severity: "CRITICAL",
    regex:
      /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g,
    message: "Hardcoded PEM private key detected.",
  },
  {
    id: "OPENAI_KEY",
    severity: "CRITICAL",
    regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g,
    message: "Hardcoded OpenAI API key detected.",
  },
  {
    id: "ANTHROPIC_KEY",
    severity: "CRITICAL",
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    message: "Hardcoded Anthropic API key detected.",
  },
  {
    id: "GITHUB_TOKEN",
    severity: "CRITICAL",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{24,}\b/g,
    message: "Hardcoded GitHub personal access token detected.",
  },
  {
    id: "AWS_ACCESS_KEY",
    severity: "HIGH",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    message: "Hardcoded AWS access key ID detected.",
  },
  {
    id: "STRIPE_SECRET_KEY",
    severity: "CRITICAL",
    regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}\b/g,
    message: "Hardcoded Stripe live secret key detected.",
  },
  {
    id: "SLACK_TOKEN",
    severity: "HIGH",
    regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
    message: "Hardcoded Slack token detected.",
  },
  {
    id: "EVM_HEX_PRIVATE_KEY",
    severity: "CRITICAL",
    regex: /(?<=\b(?:private[_-]?key|privkey|secret|pk)\s*[:=]\s*["']?)(?:0x)?[a-fA-F0-9]{64}\b/gi,
    message: "Hardcoded EVM 64-hex private key detected.",
  },
  {
    id: "BEARER_CREDENTIAL",
    severity: "HIGH",
    regex: /\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._-]{20,}/gi,
    message: "Hardcoded HTTP Bearer credential detected.",
  },
];

function indexToLineCol(text, index) {
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < index; i += 1) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
      lastNl = i;
    }
  }
  return { line, column: index - lastNl };
}

function safeSnippet(matchText, maskSecret = false) {
  const raw = String(matchText);
  if (maskSecret) {
    return raw.length > 10 ? `${raw.slice(0, 4)}...${raw.slice(-2)}` : "[REDACTED]";
  }
  const escaped = raw
    .replace(
      /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g,
      (ch) => `\\u${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}`
    )
    .replace(
      /[\u{E0000}-\u{E007F}]/gu,
      (ch) => `\\u{${ch.codePointAt(0).toString(16).toUpperCase()}}`
    )
    .replace(/\s+/g, " ")
    .trim();
  return escaped.length > 120 ? `${escaped.slice(0, 117)}...` : escaped;
}

function computeVerdict(findings) {
  let score = 0;
  for (const f of findings) {
    score += SEVERITY_WEIGHT[f.severity] || 5;
  }
  const riskScore = Math.min(100, score);
  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  let rawVerdict = "SAFE";
  if (hasCritical || riskScore >= 60) {
    rawVerdict = "CRITICAL";
  } else if (riskScore >= 30) {
    rawVerdict = "DANGEROUS";
  } else if (riskScore > 0) {
    rawVerdict = "CAUTION";
  }

  let verdict = "PASS";
  if (rawVerdict === "CRITICAL" || rawVerdict === "DANGEROUS") {
    verdict = "BLOCK";
  } else if (rawVerdict === "CAUTION") {
    verdict = "WARN";
  }
  return { riskScore, rawVerdict, verdict };
}

function runRulesOnText(text, rules, { maskSecrets = false, maxHitsPerRule = 8 } = {}) {
  const findings = [];
  for (const rule of rules) {
    rule.regex.lastIndex = 0;
    let match;
    let hits = 0;
    while ((match = rule.regex.exec(text)) !== null) {
      hits += 1;
      const loc = indexToLineCol(text, match.index);
      findings.push({
        rule_id: rule.id,
        severity: rule.severity,
        line: loc.line,
        column: loc.column,
        snippet: safeSnippet(match[0], maskSecrets),
        message: rule.message,
        remediation: rule.remediation || "Remove or rotate exposed secret / malicious payload.",
      });
      if (match[0].length === 0) {
        rule.regex.lastIndex += 1;
      }
      if (hits >= maxHitsPerRule) break;
    }
  }
  return findings;
}

function scanFile(filePath, relPath) {
  const rawText = fs.readFileSync(filePath, "utf8");
  const lowerBase = path.basename(filePath).toLowerCase();
  const isMcpConfig = lowerBase !== "skill.md";
  const findings = [];

  if (isMcpConfig) {
    findings.push(...runRulesOnText(rawText, [...MCP_POISON_PATTERNS, ...SKILL_RULES]));
    findings.push(...runRulesOnText(rawText, SECRET_PATTERNS, { maskSecrets: true, maxHitsPerRule: 5 }));
    try {
      const parsed = JSON.parse(rawText);
      const tools = Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed?.tools)
          ? parsed.tools
          : [];
      for (const tool of tools) {
        const serialized = JSON.stringify(tool);
        const toolFindings = runRulesOnText(serialized, MCP_POISON_PATTERNS, { maxHitsPerRule: 5 });
        for (const tf of toolFindings) {
          if (!findings.some((existing) => existing.rule_id === tf.rule_id && existing.snippet === tf.snippet)) {
            findings.push({ ...tf, tool: String(tool?.name || "unnamed_tool") });
          }
        }
      }
    } catch {
      findings.push({
        rule_id: "INVALID_MCP_JSON",
        severity: "MEDIUM",
        line: 1,
        column: 1,
        snippet: relPath,
        message: "MCP configuration file is not valid JSON.",
        remediation: "Fix JSON syntax errors in MCP config.",
      });
    }
  } else {
    findings.push(...runRulesOnText(rawText, SKILL_RULES));
    findings.push(...runRulesOnText(rawText, SECRET_PATTERNS, { maskSecrets: true, maxHitsPerRule: 5 }));
  }

  const { riskScore, rawVerdict, verdict } = computeVerdict(findings);
  const sha256 = crypto.createHash("sha256").update(rawText, "utf8").digest("hex");

  return {
    file: relPath,
    type: isMcpConfig ? "mcp_config" : "skill_markdown",
    verdict,
    rawVerdict,
    riskScore,
    findings,
    sha256,
  };
}

function discoverTargets(targetPath) {
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    return [];
  }
  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    return [resolved];
  }

  const results = [];
  function walk(dir) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(path.join(dir, entry.name));
      } else if (entry.isFile()) {
        if (TARGET_FILENAMES.has(entry.name.toLowerCase())) {
          results.push(path.join(dir, entry.name));
        }
      }
    }
  }

  walk(resolved);
  results.sort();
  return results;
}

function escapeAnnotation(val) {
  return String(val ?? "")
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A");
}

function writeOutput(name, value) {
  const outFile = process.env.GITHUB_OUTPUT;
  if (outFile) {
    fs.appendFileSync(outFile, `${name}=${value}\n`, "utf8");
  }
}

function writeSummary(results, overallVerdict, totalFindings, totalRisk) {
  const summaryFile = process.env.GITHUB_STEP_SUMMARY;
  const badge =
    overallVerdict === "PASS"
      ? "PASS (Clean)"
      : overallVerdict === "WARN"
        ? "WARN (Caution)"
        : "BLOCK (High/Critical Risk)";

  const lines = [
    `## SkillShield Security Firewall Report`,
    ``,
    `- **Verdict:** \`${badge}\``,
    `- **Files Scanned:** \`${results.length}\``,
    `- **Total Findings:** \`${totalFindings}\``,
    `- **Peak Risk Score:** \`${totalRisk}/100\``,
    ``,
  ];

  if (results.length > 0) {
    lines.push(`| File | Type | Verdict | Risk | Findings |`);
    lines.push(`| --- | --- | --- | --- | --- |`);
    for (const r of results) {
      lines.push(`| \`${r.file}\` | ${r.type} | **${r.verdict}** | ${r.riskScore}/100 | ${r.findings.length} |`);
    }
    lines.push(``);
  } else {
    lines.push(`No \`SKILL.md\`, \`.mcp.json\`, \`mcp_config.json\`, or \`claude_desktop_config.json\` files found in target path.`);
    lines.push(``);
  }

  if (totalFindings > 0) {
    lines.push(`### Top Findings`);
    lines.push(`| Severity | Rule | File | Line | Details |`);
    lines.push(`| --- | --- | --- | --- | --- |`);
    let shown = 0;
    for (const r of results) {
      for (const f of r.findings) {
        if (shown >= 30) break;
        lines.push(`| **${f.severity}** | \`${f.rule_id}\` | \`${r.file}\` | ${f.line} | ${f.message.replace(/\|/g, "\\|")} |`);
        shown += 1;
      }
    }
    lines.push(``);
  }

  lines.push(`---`);
  lines.push(
    `**SkillShield Resources:** [Interactive Web Scanner](https://axionaut.github.io/GoldRush/skillshield/) · ` +
      `[AI Agent & MCP Security Leaderboard](https://axionaut.github.io/GoldRush/skillshield/leaderboard.html) · ` +
      `[SkillShield Pro CLI + CI Kit (25% off w/ LAUNCH25)](https://axionaut.gumroad.com/l/amyws/LAUNCH25)`
  );

  const markdown = lines.join("\n") + "\n";
  if (summaryFile) {
    fs.appendFileSync(summaryFile, markdown, "utf8");
  }
}

function main() {
  const inputPath = (process.env.INPUT_PATH || ".").trim() || ".";
  const failOn = (process.env["INPUT_FAIL-ON"] || process.env.INPUT_FAIL_ON || "BLOCK")
    .trim()
    .toUpperCase();

  const workspaceRoot = process.cwd();
  const files = discoverTargets(inputPath);
  const results = [];
  const allFindings = [];
  let peakRisk = 0;

  console.log(`SkillShield Security Scanner — scanning '${inputPath}' (${files.length} target file(s))`);

  for (const absPath of files) {
    const relPath = path.relative(workspaceRoot, absPath).split(path.sep).join("/");
    const result = scanFile(absPath, relPath);
    results.push(result);
    if (result.riskScore > peakRisk) peakRisk = result.riskScore;

    for (const f of result.findings) {
      allFindings.push({ ...f, file: relPath });
      const level = f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning";
      const msg = escapeAnnotation(`[${f.severity}] ${f.message} | Snippet: ${f.snippet}`);
      console.log(`::${level} file=${relPath},line=${f.line},col=${f.column},title=${f.rule_id}::${msg}`);
    }
  }

  const { verdict: overallVerdict } = computeVerdict(allFindings);
  const totalFindings = allFindings.length;
  const hasCritical = allFindings.some((f) => f.severity === "CRITICAL");

  writeOutput("verdict", overallVerdict);
  writeOutput("findings-count", String(totalFindings));
  writeSummary(results, overallVerdict, totalFindings, peakRisk);

  console.log(`SkillShield Verdict: ${overallVerdict} | Files: ${results.length} | Findings: ${totalFindings} | Peak Risk: ${peakRisk}/100`);
  console.log(`Leaderboard: https://axionaut.github.io/GoldRush/skillshield/leaderboard.html`);
  console.log(`SkillShield Pro CLI + CI Kit: https://axionaut.gumroad.com/l/amyws/LAUNCH25`);

  let shouldFail = false;
  if (failOn === "NONE") {
    shouldFail = false;
  } else if (failOn === "CRITICAL") {
    shouldFail = hasCritical;
  } else if (failOn === "WARN" || failOn === "CAUTION") {
    shouldFail = overallVerdict === "BLOCK" || overallVerdict === "WARN";
  } else {
    // Default: BLOCK
    shouldFail = overallVerdict === "BLOCK";
  }

  if (shouldFail) {
    console.error(`SkillShield failed the check (verdict=${overallVerdict}, fail-on=${failOn}).`);
    process.exit(1);
  }
}

main();
