#!/usr/bin/env node
/**
 * MARE Report Validator & Linter
 * Ensures all technical analyses maintain publication-grade integrity,
 * valid metadata schema, sanitized image assets, and verified IoCs.
 */

const fs = require('fs');
const path = require('path');

const ROOT_DIR = path.resolve(__dirname, '..');
const ANALYSIS_DIR = path.join(ROOT_DIR, 'Malware Analysis');
const ARTICLES_DIR = path.join(ROOT_DIR, 'Articles');
const PLATFORMS = ['Windows', 'macOS', 'Linux', 'Cross-Platform'];

// Colors for terminal output
const RESET = '\x1b[0m';
const BOLD = '\x1b[1m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const RED = '\x1b[31m';
const CYAN = '\x1b[36m';

const VALID_CATEGORIES = new Set([
  'Malware Family Analysis',
  'Threat Intelligence & APTs',
  'Reverse Engineering Techniques',
  'Ransomware & Wipers'
]);

let totalReports = 0;
let totalErrors = 0;
let totalWarnings = 0;

console.log(`${BOLD}${CYAN}=== MARE Pre-Flight Technical Report Validator ===${RESET}\n`);

if (!fs.existsSync(ANALYSIS_DIR) && !fs.existsSync(ARTICLES_DIR)) {
  console.error(`${RED}Error: Neither Malware Analysis nor Articles directory was found in ${ROOT_DIR}${RESET}`);
  process.exit(1);
}

function auditFolder(fullDir, scopeLabel, isArticleDir) {
  totalReports++;
  const dirName = path.basename(fullDir);
  const mdPath = path.join(fullDir, 'README.md');
  const metaPath = path.join(fullDir, 'meta.json');

  const errors = [];
  const warnings = [];

  if (!fs.existsSync(mdPath)) {
    errors.push(`Missing README.md in investigation folder`);
  } else {
    const mdContent = fs.readFileSync(mdPath, 'utf8');

    if (!mdContent.match(/^#\s+.+$/m)) {
      warnings.push(`README.md lacks a primary '# Title' heading`);
    }

    const codeFenceCount = (mdContent.match(/```/g) || []).length;
    if (codeFenceCount % 2 !== 0) {
      errors.push(`Unclosed markdown code block detected (odd count of \`\`\` fences: ${codeFenceCount})`);
    }

    const imgRegex = /!\[([^\]]*)\]\(([^)]+)\)|<img[^>]+src=["']([^"']+)["']/gi;
    let imgMatch;
    while ((imgMatch = imgRegex.exec(mdContent)) !== null) {
      const rawSrc = (imgMatch[2] || imgMatch[3] || '').trim();
      if (!rawSrc) continue;
      if (rawSrc.startsWith('http://') || rawSrc.startsWith('https://')) continue;

      const cleanSrc = decodeURIComponent(rawSrc.split('#')[0].split('?')[0]);
      let absImgPath = path.resolve(fullDir, cleanSrc);

      if (!fs.existsSync(absImgPath)) {
        const targetBase = path.basename(cleanSrc);
        const findImgRec = (dir) => {
          try {
            const entries = fs.readdirSync(dir, { withFileTypes: true });
            for (const ent of entries) {
              if (ent.name.startsWith('.')) continue;
              const full = path.join(dir, ent.name);
              if (ent.isDirectory()) {
                const res = findImgRec(full);
                if (res) return res;
              } else if (ent.isFile() && (ent.name === targetBase || ent.name.toLowerCase() === targetBase.toLowerCase())) {
                return full;
              }
            }
          } catch (e) {}
          return null;
        };
        const found = findImgRec(fullDir);
        if (found) absImgPath = found;
      }

      if (!fs.existsSync(absImgPath)) {
        errors.push(`Broken image reference: "${rawSrc}" does not exist on disk`);
      } else {
        const baseName = path.basename(absImgPath);
        if (/[ ()\[\]]/.test(baseName)) {
          warnings.push(`Image filename contains spaces or parentheses: "${baseName}" (recommend snake_case or hyphens)`);
        }
      }
    }
  }

  if (!fs.existsSync(metaPath)) {
    warnings.push(`No meta.json found — entry relies on dynamic build heuristics`);
  } else {
    try {
      const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));

      if (!meta.title) warnings.push(`meta.json missing 'title' field`);
      const isArticleTrack = isArticleDir || String(meta.track || '').toLowerCase() === 'article';
      if (!isArticleTrack && meta.category && !VALID_CATEGORIES.has(meta.category)) {
        warnings.push(`Unrecognized category: "${meta.category}". Standard categories are: ${Array.from(VALID_CATEGORIES).join(', ')}`);
      }

      if (meta.hashVal) {
        const h = meta.hashVal.trim();
        if (meta.hashType === 'SHA-256' && !/^[a-fA-F0-9]{64}$/.test(h)) {
          warnings.push(`Invalid SHA-256 format in meta.json: "${h}" (expected 64 hex characters)`);
        } else if (meta.hashType === 'MD5' && !/^[a-fA-F0-9]{32}$/.test(h)) {
          warnings.push(`Invalid MD5 format in meta.json: "${h}" (expected 32 hex characters)`);
        }
      }

      if (meta.tlp) {
        const validTlps = new Set(['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED']);
        if (!validTlps.has(String(meta.tlp).toUpperCase())) {
          warnings.push(`Unrecognized TLP marking: "${meta.tlp}". Expected: ${Array.from(validTlps).join(', ')}`);
        }
      }

      if (meta.severity) {
        const validSev = new Set(['critical', 'high', 'medium', 'low']);
        if (!validSev.has(String(meta.severity).toLowerCase())) {
          warnings.push(`Unrecognized severity: "${meta.severity}". Expected: Critical, High, Medium, or Low`);
        }
      }

      if (meta.secondaryHash) {
        const sh = String(meta.secondaryHash).trim();
        if (!/^[a-fA-F0-9]{32}$/.test(sh) && !/^[a-fA-F0-9]{40}$/.test(sh)) {
          warnings.push(`Invalid secondaryHash format in meta.json: "${sh}" (expected 32-char MD5 or 40-char SHA-1)`);
        }
      }

      if (meta.imphash) {
        const ih = String(meta.imphash).trim();
        if (!/^[a-fA-F0-9]{32}$/.test(ih)) {
          warnings.push(`Invalid imphash format in meta.json: "${ih}" (expected 32 hex characters)`);
        }
      }
    } catch (err) {
      errors.push(`Invalid JSON syntax in meta.json: ${err.message}`);
    }
  }

  if (errors.length > 0) {
    totalErrors += errors.length;
    console.log(`${RED}[FAIL] [${scopeLabel}] ${dirName}${RESET}`);
    errors.forEach(e => console.log(`   ${RED}- ERROR: ${e}${RESET}`));
    warnings.forEach(w => console.log(`   ${YELLOW}- WARN: ${w}${RESET}`));
  } else if (warnings.length > 0) {
    totalWarnings += warnings.length;
    console.log(`${YELLOW}[WARN] [${scopeLabel}] ${dirName}${RESET}`);
    warnings.forEach(w => console.log(`   ${YELLOW}- WARN: ${w}${RESET}`));
  }
}

PLATFORMS.forEach(os => {
  const osDir = path.join(ANALYSIS_DIR, os);
  if (!fs.existsSync(osDir)) return;
  const entries = fs.readdirSync(osDir).filter(e => !e.startsWith('.') && fs.statSync(path.join(osDir, e)).isDirectory());
  entries.forEach(dirName => auditFolder(path.join(osDir, dirName), os, false));
});

if (fs.existsSync(ARTICLES_DIR)) {
  const entries = fs.readdirSync(ARTICLES_DIR).filter(e => !e.startsWith('.') && fs.statSync(path.join(ARTICLES_DIR, e)).isDirectory());
  entries.forEach(entryName => {
    const entryPath = path.join(ARTICLES_DIR, entryName);
    if (fs.existsSync(path.join(entryPath, 'README.md'))) {
      auditFolder(entryPath, 'Article', true);
    } else {
      const subDirs = fs.readdirSync(entryPath).filter(e => !e.startsWith('.') && fs.statSync(path.join(entryPath, e)).isDirectory());
      subDirs.forEach(subName => auditFolder(path.join(entryPath, subName), `Article/${entryName}`, true));
    }
  });
}

console.log(`\n${BOLD}========================================${RESET}`);
console.log(`${BOLD}Total Reports & Articles Audited:${RESET} ${totalReports}`);
console.log(`${BOLD}Errors:${RESET}   ${totalErrors === 0 ? GREEN + '0' : RED + totalErrors}${RESET}`);
console.log(`${BOLD}Warnings:${RESET} ${totalWarnings === 0 ? GREEN + '0' : YELLOW + totalWarnings}${RESET}`);

if (totalErrors > 0) {
  console.log(`\n${RED}${BOLD}Validation failed with ${totalErrors} error(s). Please fix before building.${RESET}\n`);
  process.exit(1);
} else {
  console.log(`\n${GREEN}${BOLD}[OK] All reports and articles passed pre-flight validation!${RESET}\n`);
  process.exit(0);
}
