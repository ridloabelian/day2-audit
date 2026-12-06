import { ALL_RULES } from '../rules/index.js';
import { computeFindingFingerprint } from '../scanner/baseline.js';
import type { ScanResult, Severity } from '../types.js';

type SarifLevel = 'error' | 'warning';

function toSarifLevel(severity: Severity): SarifLevel {
  return severity === 'MEDIUM' ? 'warning' : 'error';
}

function toSecuritySeverity(severity: Severity): string {
  switch (severity) {
    case 'CRITICAL':
      return '9.0';
    case 'HIGH':
      return '7.5';
    case 'MEDIUM':
      return '5.0';
  }
}

export function renderSarifReport(result: ScanResult): string {
  const sarifLog = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'day2-audit',
            version: result.toolVersion,
            informationUri: 'https://github.com/ridloabelian/day2-audit',
            rules: ALL_RULES.map((rule) => ({
              id: rule.id,
              name: rule.title,
              shortDescription: {
                text: rule.title,
              },
              fullDescription: {
                text: rule.description,
              },
              helpUri: 'https://github.com/ridloabelian/day2-audit#readme',
              defaultConfiguration: {
                level: toSarifLevel(rule.severity),
              },
              properties: {
                tags: ['security', 'day2-readiness', rule.category],
                'security-severity': toSecuritySeverity(rule.severity),
              },
            })),
          },
        },
        results: result.findings.map((finding) => {
          const region: { startLine: number; snippet?: { text: string } } = {
            startLine: Math.max(1, finding.line),
          };
          if (finding.snippet) {
            region.snippet = { text: finding.snippet };
          }
          const fingerprint = finding.fingerprint ?? computeFindingFingerprint(finding);

          return {
            ruleId: finding.ruleId,
            level: toSarifLevel(finding.severity),
            message: {
              text: `${finding.message} Remediation: ${finding.remediation.replace(/\n/g, ' ')}`,
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: {
                    uri: finding.file.replace(/\\/g, '/'),
                    uriBaseId: '%SRCROOT%',
                  },
                  region,
                },
              },
            ],
            partialFingerprints: {
              primaryLocationLineHash: fingerprint,
            },
            properties: {
              category: finding.category,
              severity: finding.severity,
            },
          };
        }),
      },
    ],
  };

  return `${JSON.stringify(sarifLog, null, 2)}\n`;
}
