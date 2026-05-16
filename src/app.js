const state = {
  findings: [],
  scannedFiles: 0,
  scannedBytes: 0,
  scanStartedAt: null,
  scanEndedAt: null,
  category: "All",
  minConfidence: 0,
  errors: []
};

const MAX_TEXT_BYTES = 2 * 1024 * 1024;

const walletRules = [
  {
    id: "bitcoin-core-wallet",
    category: "Bitcoin Core",
    confidence: 98,
    risk: "High",
    test: file => file.nameLower === "wallet.dat" || /(^|\/)wallet\.dat$/.test(file.pathLower),
    evidence: "Bitcoin Core wallet.dat filename",
    action: "Copy this file to offline read-only media before opening it. Never overwrite it with a newer Bitcoin Core install."
  },
  {
    id: "electrum-wallet",
    category: "Electrum",
    confidence: 94,
    risk: "High",
    test: file => /electrum|default_wallet|wallets\/[^/]+$/.test(file.pathLower) && !/\.(png|jpg|jpeg|pdf)$/.test(file.nameLower),
    evidence: "Electrum-style wallet path or filename",
    action: "Open only in a verified offline Electrum environment or recover from seed on an air-gapped test machine."
  },
  {
    id: "multibit-wallet",
    category: "MultiBit",
    confidence: 92,
    risk: "High",
    test: file => /multibit|\.wallet$|\.key$/.test(file.pathLower),
    evidence: "MultiBit wallet/key artifact",
    action: "Preserve the whole folder. MultiBit recovery often needs wallet, key, info, and rolling backup files together."
  },
  {
    id: "blockchain-wallet",
    category: "Legacy Web Wallet",
    confidence: 90,
    risk: "High",
    test: file => /wallet\.aes\.json|blockchain.*wallet|\.aes\.json$/.test(file.pathLower),
    evidence: "Legacy encrypted web-wallet backup naming",
    action: "Treat as sensitive encrypted wallet material. Do not paste it into web tools; use a local recovery workflow."
  },
  {
    id: "hardware-wallet-export",
    category: "Hardware Wallet",
    confidence: 76,
    risk: "Medium",
    test: file => /trezor|ledger|coldcard|bitbox|jade|hardware.wallet|backup-card/.test(file.pathLower),
    evidence: "Hardware wallet vendor or backup wording",
    action: "Use vendor-verified software in watch-only mode first. Confirm whether this is a label, xpub, descriptor, or seed-adjacent note."
  },
  {
    id: "modern-desktop-wallet",
    category: "Desktop Wallet",
    confidence: 82,
    risk: "Medium",
    test: file => /sparrow|specter|wasabi|samourai|bluewallet|breadwallet|copay|armory/.test(file.pathLower),
    evidence: "Known Bitcoin wallet app name",
    action: "Preserve the app folder and exports together. Identify whether recovery requires descriptor, seed, passphrase, or hardware signer."
  },
  {
    id: "seed-or-recovery-filename",
    category: "Seed/Secret Candidate",
    confidence: 88,
    risk: "High",
    test: file => /seed|mnemonic|recovery.phrase|private.key|xprv|passphrase|wallet.password/.test(file.pathLower),
    evidence: "Filename suggests seed phrase, passphrase, or private-key material",
    action: "Do not open on an internet-connected machine unless you are sure it is a decoy or already compromised."
  },
  {
    id: "backup-archive",
    category: "Backup Archive",
    confidence: 64,
    risk: "Medium",
    test: file => /\.(zip|7z|rar|tar|gz|tgz|bak|backup)$/.test(file.nameLower) && /bitcoin|btc|wallet|seed|backup|crypto/.test(file.pathLower),
    evidence: "Backup/archive filename near Bitcoin or wallet keywords",
    action: "Duplicate the archive first, then inspect contents offline. Keep original timestamps intact."
  },
  {
    id: "bitcoin-config",
    category: "Node Config",
    confidence: 58,
    risk: "Low",
    test: file => /bitcoin\.conf|peers\.dat|mempool\.dat|blocks\/|chainstate\//.test(file.pathLower),
    evidence: "Bitcoin node configuration or data directory artifact",
    action: "Useful context, but usually not spendable wallet material by itself. Search nearby folders for wallet.dat."
  },
  {
    id: "browser-extension-store",
    category: "Browser/Extension Data",
    confidence: 54,
    risk: "Medium",
    test: file => /leveldb|local.storage|indexeddb|\.ldb$|\.sqlite$/.test(file.pathLower) && /wallet|bitcoin|crypto|extension|brave|chrome|firefox/.test(file.pathLower),
    evidence: "Browser database path near wallet or crypto keywords",
    action: "Preserve the browser profile before launching the browser. Extension wallet data can be overwritten during sync."
  },
  {
    id: "tax-or-exchange-record",
    category: "Tax/Exchange Record",
    confidence: 42,
    risk: "Low",
    test: file => /coinbase|kraken|binance|cash.app|square|1099|tax|statement|trade|transaction/.test(file.pathLower),
    evidence: "Exchange or tax record keyword",
    action: "Not direct recovery material, but useful for proving ownership, cost basis, and account history."
  }
];

const contentRules = [
  {
    id: "private-key-pattern",
    category: "Private Key Candidate",
    confidence: 99,
    risk: "High",
    sensitive: true,
    test: text => /\b(xprv|yprv|zprv)[1-9A-HJ-NP-Za-km-z]{20,}\b/.test(text) || /\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b/.test(text),
    evidence: "Content contains a redacted private-key-like pattern",
    action: "Stop using this online environment for recovery. Move the file to an offline machine and assume the secret is live."
  },
  {
    id: "seed-language",
    category: "Seed/Secret Candidate",
    confidence: 92,
    risk: "High",
    sensitive: true,
    test: text => /\b(seed phrase|recovery phrase|mnemonic phrase|mnemonic seed|twelve words|twenty four words|24 words|12 words)\b/i.test(text),
    evidence: "Content mentions seed or mnemonic recovery wording",
    action: "Do not copy the contents into chat, email, screenshots, or web recovery tools. Verify offline only."
  },
  {
    id: "password-hints",
    category: "Password Hint",
    confidence: 70,
    risk: "Medium",
    sensitive: true,
    test: text => /\b(wallet password|passphrase|password hint|old password|btc password|bitcoin password)\b/i.test(text),
    evidence: "Content mentions wallet password or passphrase hints",
    action: "Record only that hints exist. Avoid exposing exact words until you are in an offline recovery workflow."
  },
  {
    id: "descriptor-xpub",
    category: "Watch-Only Data",
    confidence: 68,
    risk: "Low",
    sensitive: false,
    test: text => /\b(xpub|ypub|zpub|descriptor|wpkh|sh\(wpkh|multi\()\b/i.test(text),
    evidence: "Content looks like watch-only wallet metadata",
    action: "Useful for finding addresses and balances, but probably not enough to spend without seed or signer."
  },
  {
    id: "bitcoin-address",
    category: "Address Evidence",
    confidence: 44,
    risk: "Low",
    sensitive: false,
    test: text => /\b(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}\b/.test(text),
    evidence: "Content contains Bitcoin-address-like text",
    action: "Addresses can prove history but do not recover funds alone. Use them to check chain activity."
  }
];

const baseRunway = [
  {
    title: "Freeze the evidence",
    body: "Stop editing the source drive or folder. Work from a copy when possible, especially for wallet.dat, old phone backups, archives, and browser profiles."
  },
  {
    title: "Separate spendable from contextual",
    body: "Wallet files, seeds, private keys, and hardware-wallet backups are spendable candidates. Statements, addresses, and tax files are context."
  },
  {
    title: "Move high-risk artifacts offline",
    body: "Anything flagged as seed, private key, wallet password, or encrypted wallet material belongs in an offline workflow."
  },
  {
    title: "Reconstruct the wallet story",
    body: "Use timestamps, app names, exchange records, and addresses to identify which wallet software and recovery method likely applies."
  },
  {
    title: "Test before touching real funds",
    body: "Practice restore steps with a dummy wallet or watch-only setup. Never type real secrets into websites or chat tools."
  }
];

const elements = {
  folderButton: document.querySelector("#folderButton"),
  fileInput: document.querySelector("#fileInput"),
  folderInput: document.querySelector("#folderInput"),
  demoButton: document.querySelector("#demoButton"),
  resetButton: document.querySelector("#resetButton"),
  dropZone: document.querySelector("#dropZone"),
  scanStatus: document.querySelector("#scanStatus"),
  metrics: document.querySelector("#metrics"),
  findingsList: document.querySelector("#findingsList"),
  findingMeta: document.querySelector("#findingMeta"),
  categoryFilter: document.querySelector("#categoryFilter"),
  confidenceFilter: document.querySelector("#confidenceFilter"),
  reportPreview: document.querySelector("#reportPreview"),
  runway: document.querySelector("#runway"),
  safeActions: document.querySelector("#safeActions"),
  copySummaryButton: document.querySelector("#copySummaryButton"),
  jsonReportButton: document.querySelector("#jsonReportButton"),
  htmlReportButton: document.querySelector("#htmlReportButton")
};

function normalizeFile(file, path = file.webkitRelativePath || file.name) {
  return {
    file,
    path: path || file.name,
    nameLower: file.name.toLowerCase(),
    pathLower: (path || file.name).toLowerCase(),
    size: file.size,
    modified: file.lastModified ? new Date(file.lastModified).toISOString() : null
  };
}

function fileSize(bytes) {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / Math.pow(1024, index)).toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

function escapeHTML(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function riskClass(risk) {
  if (risk === "High") return "high";
  if (risk === "Medium") return "medium";
  return "low";
}

function mergedRisk(matches) {
  if (matches.some(match => match.risk === "High")) return "High";
  if (matches.some(match => match.risk === "Medium")) return "Medium";
  return "Low";
}

function canReadAsText(item) {
  if (item.size > MAX_TEXT_BYTES) return false;
  const name = item.nameLower;
  return /\.(txt|md|json|csv|log|conf|ini|xml|html|htm|yaml|yml|dat|wallet|key|bak|backup)$/.test(name)
    || /seed|mnemonic|recovery|wallet|password|bitcoin|btc|descriptor|xpub|private/.test(item.pathLower);
}

async function scanTextContent(item) {
  if (!canReadAsText(item)) return [];

  try {
    const text = await item.file.text();
    return contentRules
      .filter(rule => rule.test(text))
      .map(rule => ({
        id: rule.id,
        category: rule.category,
        confidence: rule.confidence,
        risk: rule.risk,
        sensitive: rule.sensitive,
        evidence: rule.evidence,
        action: rule.action
      }));
  } catch (error) {
    state.errors.push(`Could not inspect text patterns for ${item.path}: ${error.message}`);
    return [];
  }
}

async function scanOne(item) {
  const metadataMatches = walletRules
    .filter(rule => rule.test(item))
    .map(rule => ({
      id: rule.id,
      category: rule.category,
      confidence: rule.confidence,
      risk: rule.risk,
      sensitive: false,
      evidence: rule.evidence,
      action: rule.action
    }));

  const contentMatches = await scanTextContent(item);
  const matches = [...metadataMatches, ...contentMatches];
  if (!matches.length) return null;

  const topConfidence = Math.max(...matches.map(match => match.confidence));
  const category = matches.sort((a, b) => b.confidence - a.confidence)[0].category;

  return {
    id: crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random()}`,
    name: item.file.name,
    path: item.path,
    size: item.size,
    modified: item.modified,
    category,
    confidence: topConfidence,
    risk: mergedRisk(matches),
    sensitive: matches.some(match => match.sensitive),
    evidence: matches.map(match => match.evidence),
    actions: Array.from(new Set(matches.map(match => match.action))),
    matchIds: matches.map(match => match.id)
  };
}

async function scanItems(items) {
  resetState(false);
  state.scanStartedAt = new Date();
  setStatus("Scanning");

  const findings = [];
  let index = 0;
  for (const item of items) {
    index += 1;
    state.scannedFiles += 1;
    state.scannedBytes += item.size || 0;

    if (index % 15 === 0) {
      setStatus(`Scanning ${index}`);
      render();
      await new Promise(resolve => setTimeout(resolve, 0));
    }

    const finding = await scanOne(item);
    if (finding) findings.push(finding);
  }

  findings.sort((a, b) => b.confidence - a.confidence || b.size - a.size);
  state.findings = findings;
  state.scanEndedAt = new Date();
  setStatus("Complete");
  render();
}

async function* walkDirectory(handle, path = "") {
  for await (const [name, child] of handle.entries()) {
    const nextPath = `${path}${name}`;
    if (child.kind === "file") {
      const file = await child.getFile();
      yield normalizeFile(file, nextPath);
    } else if (child.kind === "directory") {
      yield* walkDirectory(child, `${nextPath}/`);
    }
  }
}

async function collectDirectory(handle) {
  const items = [];
  for await (const item of walkDirectory(handle)) items.push(item);
  return items;
}

function filesFromInput(fileList) {
  return Array.from(fileList).map(file => normalizeFile(file));
}

function traverseEntry(entry, path = "") {
  return new Promise(resolve => {
    if (entry.isFile) {
      entry.file(file => resolve([normalizeFile(file, `${path}${file.name}`)]), () => resolve([]));
      return;
    }

    if (!entry.isDirectory) {
      resolve([]);
      return;
    }

    const reader = entry.createReader();
    const allEntries = [];

    function readBatch() {
      reader.readEntries(async entries => {
        if (!entries.length) {
          const nested = await Promise.all(allEntries.map(child => traverseEntry(child, `${path}${entry.name}/`)));
          resolve(nested.flat());
          return;
        }
        allEntries.push(...entries);
        readBatch();
      }, () => resolve([]));
    }

    readBatch();
  });
}

async function filesFromDrop(event) {
  const items = Array.from(event.dataTransfer.items || []);
  const entries = items.map(item => item.webkitGetAsEntry && item.webkitGetAsEntry()).filter(Boolean);
  if (entries.length) {
    const nested = await Promise.all(entries.map(entry => traverseEntry(entry)));
    return nested.flat();
  }
  return filesFromInput(event.dataTransfer.files || []);
}

function setStatus(text) {
  elements.scanStatus.textContent = text;
}

function resetState(shouldRender = true) {
  state.findings = [];
  state.scannedFiles = 0;
  state.scannedBytes = 0;
  state.scanStartedAt = null;
  state.scanEndedAt = null;
  state.errors = [];
  state.category = "All";
  state.minConfidence = 0;
  elements.categoryFilter.value = "All";
  elements.confidenceFilter.value = "0";
  setStatus("Ready");
  if (shouldRender) render();
}

function categories() {
  return ["All", ...Array.from(new Set(state.findings.map(finding => finding.category))).sort()];
}

function filteredFindings() {
  return state.findings.filter(finding => {
    const categoryMatch = state.category === "All" || finding.category === state.category;
    const confidenceMatch = finding.confidence >= Number(state.minConfidence);
    return categoryMatch && confidenceMatch;
  });
}

function renderMetrics() {
  const highConfidence = state.findings.filter(finding => finding.confidence >= 85).length;
  const sensitive = state.findings.filter(finding => finding.sensitive || finding.risk === "High").length;
  const walletCandidates = state.findings.filter(finding => !["Tax/Exchange Record", "Address Evidence", "Node Config"].includes(finding.category)).length;

  elements.metrics.innerHTML = [
    metric("Files reviewed", state.scannedFiles.toLocaleString(), fileSize(state.scannedBytes)),
    metric("Findings", state.findings.length.toLocaleString(), "Wallet, backup, context, and secret candidates"),
    metric("High confidence", highConfidence.toLocaleString(), "Artifacts scored 85 or higher"),
    metric("Sensitive leads", sensitive.toLocaleString(), `${walletCandidates} recovery-relevant candidates`)
  ].join("");
}

function metric(label, value, note) {
  return `<div class="metric"><strong>${escapeHTML(value)}</strong><span>${escapeHTML(label)} · ${escapeHTML(note)}</span></div>`;
}

function renderFilters() {
  const current = state.category;
  elements.categoryFilter.innerHTML = categories()
    .map(category => `<option value="${escapeHTML(category)}">${escapeHTML(category)}</option>`)
    .join("");
  elements.categoryFilter.value = categories().includes(current) ? current : "All";
}

function renderFindings() {
  const findings = filteredFindings();
  elements.findingMeta.textContent = state.scanEndedAt
    ? `${findings.length} visible of ${state.findings.length} findings. Report generated locally.`
    : "Run a scan to build a recovery map.";

  if (!state.scanEndedAt && !state.findings.length) {
    elements.findingsList.innerHTML = `<div class="empty">Select a folder or load the demo scan to see KeySafe classify wallet artifacts.</div>`;
    return;
  }

  if (!findings.length) {
    elements.findingsList.innerHTML = `<div class="empty">No findings match the current filters.</div>`;
    return;
  }

  elements.findingsList.innerHTML = findings.map(finding => `
    <article class="finding">
      <div class="finding-top">
        <div>
          <h3>${escapeHTML(finding.name)}</h3>
          <div class="path">${escapeHTML(finding.path)}</div>
          <div class="tags">
            <span class="tag ${riskClass(finding.risk)}">${escapeHTML(finding.risk)} risk</span>
            <span class="tag category">${escapeHTML(finding.category)}</span>
            <span class="tag">${escapeHTML(fileSize(finding.size))}</span>
            ${finding.sensitive ? `<span class="tag high">Redacted secret signal</span>` : ""}
          </div>
          <p>${escapeHTML(finding.actions[0] || "Preserve this artifact and verify it offline.")}</p>
        </div>
        <div class="score"><div><strong>${finding.confidence}</strong><span>confidence</span></div></div>
      </div>
      <div class="finding-details">
        <div>
          <h3>Evidence</h3>
          <ul class="evidence-list">${finding.evidence.map(item => `<li>${escapeHTML(item)}</li>`).join("")}</ul>
        </div>
        <div>
          <h3>Safe action queue</h3>
          <ul class="evidence-list">${finding.actions.slice(0, 3).map(item => `<li>${escapeHTML(item)}</li>`).join("")}</ul>
        </div>
      </div>
    </article>
  `).join("");
}

function buildRunway() {
  const steps = [...baseRunway];
  if (state.findings.some(finding => finding.category === "Bitcoin Core")) {
    steps.splice(1, 0, {
      title: "Protect wallet.dat originals",
      body: "Bitcoin Core wallet files can be overwritten or migrated. Make multiple read-only copies before opening them."
    });
  }
  if (state.findings.some(finding => finding.sensitive)) {
    steps.splice(2, 0, {
      title: "Switch to offline handling",
      body: "KeySafe found redacted secret-like signals. Continue recovery on an air-gapped machine and do not paste contents into online tools."
    });
  }
  if (state.findings.some(finding => finding.category === "Tax/Exchange Record")) {
    steps.push({
      title: "Use exchange records as proof",
      body: "Statements and 1099 files can help reconstruct ownership, balances, and tax basis even when they cannot spend coins."
    });
  }
  return steps.slice(0, 7);
}

function renderRunway() {
  elements.runway.innerHTML = buildRunway().map(step => `
    <li><strong>${escapeHTML(step.title)}</strong><span>${escapeHTML(step.body)}</span></li>
  `).join("");
}

function renderSafeActions() {
  const actions = [
    {
      title: "Make a forensic copy",
      body: "If this came from an old disk, USB stick, or phone backup, duplicate it before trying recovery tools."
    },
    {
      title: "Do a watch-only check first",
      body: "When possible, use addresses, xpubs, or descriptors to confirm funds before exposing spend keys."
    },
    {
      title: "Write a chain-of-custody note",
      body: "Record where each artifact came from, who handled it, and whether it was copied or opened."
    }
  ];

  if (state.findings.some(finding => finding.sensitive)) {
    actions.unshift({
      title: "Do not disclose exact text",
      body: "A file appears to contain seed, private-key, or password-adjacent material. Keep exact words out of screenshots, chats, and cloud notes."
    });
  }

  elements.safeActions.innerHTML = actions.map(action => `
    <li><strong>${escapeHTML(action.title)}</strong><span>${escapeHTML(action.body)}</span></li>
  `).join("");
}

function buildReport() {
  return {
    product: "KeySafe",
    generatedAt: new Date().toISOString(),
    trustBoundary: {
      localOnly: true,
      uploadedFiles: false,
      privateKeyDisplay: false,
      passwordCracking: false
    },
    scan: {
      startedAt: state.scanStartedAt ? state.scanStartedAt.toISOString() : null,
      endedAt: state.scanEndedAt ? state.scanEndedAt.toISOString() : null,
      filesReviewed: state.scannedFiles,
      bytesReviewed: state.scannedBytes,
      findings: state.findings.length,
      errors: state.errors
    },
    findings: state.findings.map(finding => ({
      name: finding.name,
      path: finding.path,
      size: finding.size,
      modified: finding.modified,
      category: finding.category,
      confidence: finding.confidence,
      risk: finding.risk,
      sensitiveSignalDetected: finding.sensitive,
      evidence: finding.evidence,
      safeActions: finding.actions
    })),
    recoveryRunway: buildRunway()
  };
}

function renderReport() {
  const report = buildReport();
  if (!state.scanEndedAt && !state.findings.length) {
    elements.reportPreview.textContent = "No report yet.";
    return;
  }
  const top = report.findings.slice(0, 6);
  elements.reportPreview.textContent = JSON.stringify({
    generatedAt: report.generatedAt,
    filesReviewed: report.scan.filesReviewed,
    findings: report.scan.findings,
    topFindings: top,
    trustBoundary: report.trustBoundary
  }, null, 2);
}

function download(name, type, content) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function reportFilename(extension) {
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  return `keysafe-recovery-report-${stamp}.${extension}`;
}

function exportJSON() {
  download(reportFilename("json"), "application/json", JSON.stringify(buildReport(), null, 2));
}

function exportHTML() {
  const report = buildReport();
  const rows = report.findings.map(finding => `
    <tr>
      <td>${escapeHTML(finding.confidence)}</td>
      <td>${escapeHTML(finding.risk)}</td>
      <td>${escapeHTML(finding.category)}</td>
      <td>${escapeHTML(finding.path)}</td>
      <td>${escapeHTML(finding.evidence.join("; "))}</td>
      <td>${escapeHTML(finding.safeActions[0] || "")}</td>
    </tr>
  `).join("");

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>KeySafe Recovery Report</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 32px; color: #171c19; line-height: 1.45; }
    table { border-collapse: collapse; width: 100%; margin-top: 20px; }
    th, td { border: 1px solid #d8d0c0; padding: 8px; text-align: left; vertical-align: top; font-size: 13px; }
    th { background: #f4f1e8; }
    .note { color: #5d6660; }
  </style>
</head>
<body>
  <h1>KeySafe Recovery Report</h1>
  <p class="note">Generated ${escapeHTML(report.generatedAt)}. This report contains safe metadata only. Raw file contents, seeds, private keys, and passwords are intentionally omitted.</p>
  <p>Files reviewed: ${escapeHTML(report.scan.filesReviewed)}. Findings: ${escapeHTML(report.scan.findings)}.</p>
  <table>
    <thead><tr><th>Confidence</th><th>Risk</th><th>Category</th><th>Path</th><th>Evidence</th><th>First safe action</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="6">No findings.</td></tr>`}</tbody>
  </table>
</body>
</html>`;

  download(reportFilename("html"), "text/html", html);
}

async function copySummary() {
  const report = buildReport();
  const summary = [
    `KeySafe recovery scan: ${report.scan.findings} findings across ${report.scan.filesReviewed} files.`,
    `High-risk findings: ${report.findings.filter(finding => finding.risk === "High").length}.`,
    `Sensitive redacted signals: ${report.findings.filter(finding => finding.sensitiveSignalDetected).length}.`,
    "",
    "Top findings:",
    ...report.findings.slice(0, 5).map(finding => `- ${finding.confidence}/100 ${finding.risk} ${finding.category}: ${finding.path}`)
  ].join("\n");

  try {
    await navigator.clipboard.writeText(summary);
    setStatus("Copied");
  } catch {
    elements.reportPreview.textContent = summary;
    setStatus("Copy failed");
  }
}

function render() {
  renderMetrics();
  renderFilters();
  renderFindings();
  renderRunway();
  renderSafeActions();
  renderReport();
}

function demoFiles() {
  const now = Date.now();
  return [
    normalizeFile(new File(["encrypted wallet bytes"], "wallet.dat", { lastModified: now - 900000 }), "Old Mac Backup/Users/sunny/Library/Application Support/Bitcoin/wallet.dat"),
    normalizeFile(new File(["seed phrase written here in a notebook, exact words intentionally redacted"], "seed phrase notes.txt", { lastModified: now - 800000 }), "Recovered Documents/seed phrase notes.txt"),
    normalizeFile(new File(["{\"wallet_type\":\"standard\",\"keystore\":{\"type\":\"bip32\"}}"], "default_wallet", { lastModified: now - 700000 }), "Laptop Backup/.electrum/wallets/default_wallet"),
    normalizeFile(new File(["wallet password hint: old family phrase, exact hint redacted"], "btc password hints.md", { lastModified: now - 500000 }), "Documents/archive/btc password hints.md"),
    normalizeFile(new File(["statement export"], "Coinbase 1099-DA 2026.pdf", { lastModified: now - 300000 }), "Tax/Coinbase 1099-DA 2026.pdf"),
    normalizeFile(new File(["node=1\nserver=1"], "bitcoin.conf", { lastModified: now - 200000 }), "Old Node/bitcoin.conf")
  ];
}

function bindEvents() {
  elements.folderButton.addEventListener("click", async () => {
    if (!window.showDirectoryPicker) {
      elements.folderInput.click();
      return;
    }

    try {
      const handle = await window.showDirectoryPicker({ mode: "read" });
      const items = await collectDirectory(handle);
      await scanItems(items);
    } catch (error) {
      if (error.name !== "AbortError") {
        state.errors.push(error.message);
        setStatus("Folder failed");
        render();
      }
    }
  });

  elements.fileInput.addEventListener("change", async event => {
    const files = filesFromInput(event.target.files || []);
    await scanItems(files);
    elements.fileInput.value = "";
  });

  elements.folderInput.addEventListener("change", async event => {
    const files = filesFromInput(event.target.files || []);
    await scanItems(files);
    elements.folderInput.value = "";
  });

  elements.demoButton.addEventListener("click", async () => {
    await scanItems(demoFiles());
  });

  elements.resetButton.addEventListener("click", () => resetState());

  elements.categoryFilter.addEventListener("change", event => {
    state.category = event.target.value;
    render();
  });

  elements.confidenceFilter.addEventListener("change", event => {
    state.minConfidence = Number(event.target.value);
    render();
  });

  elements.jsonReportButton.addEventListener("click", exportJSON);
  elements.htmlReportButton.addEventListener("click", exportHTML);
  elements.copySummaryButton.addEventListener("click", copySummary);

  ["dragenter", "dragover"].forEach(type => {
    elements.dropZone.addEventListener(type, event => {
      event.preventDefault();
      elements.dropZone.classList.add("dragging");
    });
  });

  ["dragleave", "drop"].forEach(type => {
    elements.dropZone.addEventListener(type, event => {
      event.preventDefault();
      elements.dropZone.classList.remove("dragging");
    });
  });

  elements.dropZone.addEventListener("drop", async event => {
    const files = await filesFromDrop(event);
    await scanItems(files);
  });
}

bindEvents();
resetState();
