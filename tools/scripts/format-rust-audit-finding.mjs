export function formatAuditFinding(finding, fallbackKind) {
  const { advisory, kind, package: pkg } = finding;
  const packageLabel = `${pkg.name}@${pkg.version}`;
  if (advisory) {
    return `${advisory.id} ${packageLabel}: ${advisory.title}`;
  }
  return `${kind ?? fallbackKind} ${packageLabel}`;
}
