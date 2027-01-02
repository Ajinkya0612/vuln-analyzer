/**
 * Ubuntu / Debian host, APT, SSH, shell script, and Dockerfile security rules.
 * Pure ESM with zero Node imports so it works in both CLI and GitHub Pages Web UI.
 */
export const UBUNTU_EOL_VERSIONS = {
  '14.04': { codename: 'trusty', replacement: '24.04', status: 'eol' },
  '16.04': { codename: 'xenial', replacement: '24.04', status: 'eol' },
  '18.04': { codename: 'bionic', replacement: '24.04', status: 'eol' },
  '20.04': { codename: 'focal', replacement: '24.04', status: 'eol' },
  '21.04': { codename: 'hirsute', replacement: '24.04', status: 'eol' },
  '21.10': { codename: 'impish', replacement: '24.04', status: 'eol' },
  '22.10': { codename: 'kinetic', replacement: '24.04', status: 'eol' },
  '23.04': { codename: 'lunar', replacement: '24.04', status: 'eol' },
  '23.10': { codename: 'mantic', replacement: '24.04', status: 'eol' },
  '24.10': { codename: 'oracular', replacement: '24.04', status: 'eol' },
  trusty: { version: '14.04', replacement: '24.04', status: 'eol' },
  xenial: { version: '16.04', replacement: '24.04', status: 'eol' },
  bionic: { version: '18.04', replacement: '24.04', status: 'eol' },
  focal: { version: '20.04', replacement: '24.04', status: 'eol' },
  jammy: { version: '22.04', replacement: '24.04', status: 'supported' },
  noble: { version: '24.04', replacement: '24.04', status: 'supported' },
};

export const UBUNTU_RULES = [
  {
    id: 'UBUNTU-EOL-001',
    title: 'End-of-Life (EOL) Ubuntu base image detected',
    description:
      'Ubuntu 14.04/16.04/18.04/20.04 and expired interim releases no longer receive standard security patches.',
    severity: 'high',
    languages: ['dockerfile', 'yaml', 'other'],
    pattern:
      /^(?:FROM\s+|.*image:\s*["']?)(?:docker\.io\/)?(?:library\/)?ubuntu:(?:14\.04|16\.04|18\.04|20\.04|21\.\d+|22\.10|23\.\d+|24\.10|trusty|xenial|bionic|focal|impish|kinetic|lunar|mantic|oracular)\b/i,
    cwe: ['CWE-1104'],
    owasp: ['A06:2021-Vulnerable and Outdated Components'],
    remediation: 'Upgrade to a supported Ubuntu LTS base image (`ubuntu:24.04` or `ubuntu:22.04`).',
    fixExample: `# Use supported Ubuntu LTS pinned by version
FROM ubuntu:24.04`,
  },
  {
    id: 'UBUNTU-APT-001',
    title: 'Unauthenticated APT package installation (--allow-unauthenticated)',
    description:
      'Bypassing APT signature verification enables man-in-the-middle package tampering and arbitrary code execution as root.',
    severity: 'critical',
    languages: ['dockerfile', 'shell', 'other'],
    pattern: /--allow-unauthenticated|--force-yes|\btrusted=yes\b/i,
    cwe: ['CWE-347', 'CWE-494'],
    owasp: ['A08:2021-Software and Data Integrity Failures'],
    remediation: 'Remove `--allow-unauthenticated` / `trusted=yes` and configure valid GPG signing keys via `signed-by=`.',
    fixExample: `RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \\
    && rm -rf /var/lib/apt/lists/*`,
  },
  {
    id: 'UBUNTU-APT-002',
    title: 'Deprecated `apt-key add` usage (insecure global keyring)',
    description:
      'Keys added with `apt-key` are trusted globally for every APT repository, allowing cross-repo spoofing on Ubuntu.',
    severity: 'medium',
    languages: ['dockerfile', 'shell', 'other'],
    pattern: /\bapt-key\s+add\b/i,
    cwe: ['CWE-295'],
    owasp: ['A05:2021-Security Misconfiguration'],
    remediation: 'Store repository keys in `/etc/apt/keyrings/` and scope them with `signed-by=` in `/etc/apt/sources.list.d/`.',
    fixExample: `RUN install -m 0755 -d /etc/apt/keyrings \\
    && curl -fsSL https://example.com/repo.gpg -o /etc/apt/keyrings/example.asc \\
    && echo "deb [signed-by=/etc/apt/keyrings/example.asc] https://example.com/apt stable main" > /etc/apt/sources.list.d/example.list`,
  },
  {
    id: 'UBUNTU-APT-003',
    title: 'APT cache not cleaned or --no-install-recommends omitted',
    description:
      'Installing recommended packages and leaving `/var/lib/apt/lists/*` bloats Ubuntu container images and expands attack surface.',
    severity: 'low',
    languages: ['dockerfile'],
    pattern: /\bapt-get\s+install\b(?!.*--no-install-recommends)/i,
    cwe: ['CWE-250'],
    owasp: ['A05:2021-Security Misconfiguration'],
    remediation: 'Pass `--no-install-recommends` and remove `/var/lib/apt/lists/*` in the same `RUN` layer.',
    fixExample: `RUN apt-get update && apt-get install -y --no-install-recommends <pkg> \\
    && rm -rf /var/lib/apt/lists/*`,
  },
  {
    id: 'UBUNTU-APT-004',
    title: 'Plaintext HTTP Ubuntu APT repository source',
    description:
      'Using `http://` in APT sources exposes package metadata to tampering and downgrade attacks.',
    severity: 'medium',
    languages: ['dockerfile', 'shell', 'other'],
    pattern: /^\s*deb(?:-src)?\s+http:\/\/(?!localhost|127\.0\.0\.1)/i,
    cwe: ['CWE-319'],
    owasp: ['A02:2021-Cryptographic Failures'],
    remediation: 'Switch APT repository URLs to `https://` with `ca-certificates` installed.',
    fixExample: `deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://archive.ubuntu.com/ubuntu noble main restricted`,
  },
  {
    id: 'UBUNTU-CURL-001',
    title: 'Remote script piped directly into shell (curl/wget | sh/bash)',
    description:
      'Executing remote scripts directly without checksum or signature verification risks supply-chain compromise.',
    severity: 'high',
    languages: ['dockerfile', 'shell', 'yaml', 'other'],
    pattern: /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/i,
    cwe: ['CWE-494', 'CWE-829'],
    owasp: ['A08:2021-Software and Data Integrity Failures'],
    remediation: 'Download the script/binary first, verify its SHA-256 checksum or GPG signature, then execute.',
    fixExample: `RUN curl -fsSL https://example.com/install.sh -o /tmp/install.sh \\
    && echo "<expected-sha256>  /tmp/install.sh" | sha256sum -c - \\
    && bash /tmp/install.sh && rm /tmp/install.sh`,
  },
  {
    id: 'UBUNTU-TLS-001',
    title: 'TLS verification disabled in curl/wget (-k / --insecure / --no-check-certificate)',
    description:
      'Disabling TLS verification allows attackers to intercept or tamper with downloaded Ubuntu packages and scripts.',
    severity: 'high',
    languages: ['dockerfile', 'shell', 'yaml', 'other'],
    pattern: /\b(?:curl\s+(?:[^;\n]*\s)?(?:-k|--insecure)|wget\s+(?:[^;\n]*\s)?--no-check-certificate)\b/i,
    cwe: ['CWE-295'],
    owasp: ['A07:2021-Identification and Authentication Failures'],
    remediation: 'Remove `-k` / `--insecure` / `--no-check-certificate` and install the proper CA certificate bundle.',
    fixExample: `RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \\
    && curl -fsSL https://example.com/file.tar.gz -o file.tar.gz`,
  },
  {
    id: 'UBUNTU-PERM-001',
    title: 'World-writable permissions (chmod 777 / 666)',
    description:
      'Setting world-writable permissions allows any local user or compromised process to modify executables, configs, or secrets.',
    severity: 'high',
    languages: ['dockerfile', 'shell', 'other'],
    pattern: /\bchmod\s+(?:-R\s+)?(?:0?777|0?666|a\+rwx)\b/i,
    cwe: ['CWE-732'],
    owasp: ['A01:2021-Broken Access Control'],
    remediation: 'Use least-privilege permissions (`755` for directories/executables, `644` for configs, `600` for private keys/secrets).',
    fixExample: `RUN chmod 750 /opt/app && chmod 600 /etc/app/secret.key`,
  },
  {
    id: 'UBUNTU-DOCKER-001',
    title: 'Container explicitly configured to run as root',
    description:
      'Running the application container as `USER root` increases blast radius if a Java/Kotlin vulnerability achieves RCE.',
    severity: 'medium',
    languages: ['dockerfile'],
    pattern: /^\s*USER\s+(?:root|0)(?:\s|$)/i,
    cwe: ['CWE-250'],
    owasp: ['A05:2021-Security Misconfiguration'],
    remediation: 'Create and switch to a dedicated non-root user before `ENTRYPOINT`/`CMD`.',
    fixExample: `RUN groupadd -r app && useradd -r -g app -s /usr/sbin/nologin app
USER app`,
  },
  {
    id: 'UBUNTU-SSH-001',
    title: 'Insecure Ubuntu SSH configuration (PermitRootLogin / PasswordAuthentication / EmptyPasswords)',
    description:
      'Allowing root SSH login, password auth, or empty passwords exposes Ubuntu servers to credential stuffing and brute-force compromise.',
    severity: 'high',
    languages: ['shell', 'other'],
    pattern: /^\s*(?:PermitRootLogin\s+yes|PasswordAuthentication\s+yes|PermitEmptyPasswords\s+yes)\b/i,
    cwe: ['CWE-287', 'CWE-798'],
    owasp: ['A07:2021-Identification and Authentication Failures'],
    remediation: 'Disable root login, empty passwords, and password authentication; enforce SSH key-based auth.',
    fixExample: `PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no`,
  },
  {
    id: 'UBUNTU-FW-001',
    title: 'Ubuntu firewall or AppArmor disabled',
    description:
      'Disabling UFW (`ufw disable`), flushing iptables (`iptables -F`), or stopping AppArmor removes host-level containment.',
    severity: 'high',
    languages: ['shell', 'other'],
    pattern: /\b(?:ufw\s+disable|iptables\s+-F|systemctl\s+(?:stop|disable)\s+(?:ufw|apparmor))\b/i,
    cwe: ['CWE-693'],
    owasp: ['A05:2021-Security Misconfiguration'],
    remediation: 'Keep UFW and AppArmor enabled and allow only explicitly required ports.',
    fixExample: `sudo ufw default deny incoming
sudo ufw allow OpenSSH
sudo ufw allow 8443/tcp
sudo ufw enable`,
  },
];
