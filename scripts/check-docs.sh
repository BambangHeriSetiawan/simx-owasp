#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

docs=(
    README.md
    docs/owasp-top-10/00-overview.md
    docs/owasp-top-10/A01-broken-access-control.md
    docs/owasp-top-10/A02-cryptographic-failures.md
    docs/owasp-top-10/A03-injection.md
    docs/owasp-top-10/A04-insecure-design.md
    docs/owasp-top-10/A05-security-misconfiguration.md
    docs/owasp-top-10/A06-vulnerable-and-outdated-components.md
    docs/owasp-top-10/A07-identification-and-authentication-failures.md
    docs/owasp-top-10/A08-software-and-data-integrity-failures.md
    docs/owasp-top-10/A09-security-logging-and-monitoring-failures.md
    docs/owasp-top-10/A10-server-side-request-forgery.md
    docs/iso-27001/ciso-report-template.md
)

headings=(
    '## Overview'
    '## Common Weaknesses (CWEs)'
    '## Attack Scenarios'
    '## Vulnerable vs. Secure Code Examples'
    '## Prevention & Remediation'
    '## Detection & Testing'
    '## References'
)

for file in "${docs[@]}"; do
    [[ -f "$file" ]] || fail "Missing $file"
    case "$file" in
        docs/iso-27001/ciso-report-template.md)
            head -n 1 "$file" | grep -q '^# CISO Report Template' ||
                fail "$file is missing H1 CISO Report Template title"
            expected_headings=$(cat <<'HEADINGS'
## 1. Executive Summary
## 2. ISMS Scope and Governance
## 3. Clauses 4–10 Compliance Status
## 4. Annex A (2022) Controls Summary
## 5. Risk Assessment and Risk Treatment Plan (RTP) Status
## 6. Statement of Applicability (SoA) Summary
## 7. Security Incidents, Nonconformities and Corrective Actions
## 8. Internal Audit and Management Review
## 9. KPIs and KRIs
## 10. Action Plan and Roadmap
## Appendices
HEADINGS
)
            [[ "$(grep '^## ' "$file")" == "$expected_headings" ]] ||
                fail "$file has missing or out-of-order ISO report headings"
            for theme_row in '| 5 Organizational | 37 |' '| 6 People | 8 |' '| 7 Physical | 14 |' '| 8 Technological | 34 |' '| Total | 93 |'; do
                grep -qF "$theme_row" "$file" || fail "$file is missing Annex A summary row: $theme_row"
            done
            for ctrl in A.5.7 A.5.23 A.5.30 A.7.4 A.8.9 A.8.10 A.8.11 A.8.12 A.8.16 A.8.23 A.8.28; do
                grep -qF "| $ctrl |" "$file" || fail "$file is missing 2022 control $ctrl"
            done
            for clause in 4 5 6 7 8 9 10; do
                grep -qE "^\| ${clause}\.[0-9]+(\.[0-9]+)? \|" "$file" ||
                    fail "$file is missing a compliance row for clause $clause"
            done
            for clause in 6.3 9.3.1 9.3.2 9.3.3; do
                grep -qF "| $clause |" "$file" ||
                    fail "$file is missing the compliance row for $clause"
            done
            for letter in a b c d e f g; do
                grep -qF "| 9.3.2 $letter |" "$file" ||
                    fail "$file is missing management review input 9.3.2 $letter"
            done
            for marker in '| Risk ID | Treatment option |' '| Control ID | Include or exclude |' '| NC/CAPA ID |' '### Management review outputs (9.3.3)' '| KPI |' '| KRI |' '| Horizon | Milestone |'; do
                grep -qF "$marker" "$file" || fail "$file is missing required section/table marker: $marker"
            done
            ;;
        docs/owasp-top-10/A*.md)
            head -n 1 "$file" | grep -qE '^# A(0[1-9]|10):2021 ' ||
                fail "$file is missing an H1 category title"
            index=0
            while IFS= read -r line; do
                case "$line" in
                    '## '*)
                        [[ "$line" == "${headings[index]:-}" ]] ||
                            fail "$file has an unexpected heading: $line"
                        index=$((index + 1))
                        ;;
                esac
            done < "$file"
            [[ "$index" -eq "${#headings[@]}" ]] || fail "$file is missing headings"
            for marker in '❌ Vulnerable' '✅ Secure'; do
                count=$(grep -cF "$marker" "$file" || true)
                [[ "$count" -ge 2 ]] || fail "$file has fewer than two $marker examples"
            done
            awk '
                /❌ Vulnerable|✅ Secure/ { awaiting_fence=1; next }
                awaiting_fence && /^(```|~~~)/ {
                    awaiting_fence=0
                    tag=$0
                    sub(/^(`+|~+)[[:space:]]*/, "", tag)
                    sub(/[[:space:]].*$/, "", tag)
                    if (tag == "" || tolower(tag) == "text") exit 1
                }
            ' "$file" ||
                fail "$file has a vulnerable/secure example using a 'text' or untagged code block"
            awk '
                /❌ Vulnerable/ { awaiting="vuln"; next }
                /✅ Secure/ { awaiting="sec"; next }
                awaiting != "" && /^(```|~~~)/ {
                    tag=$0
                    sub(/^(`+|~+)[[:space:]]*/, "", tag)
                    sub(/[[:space:]].*$/, "", tag)
                    tag=tolower(tag)
                    if (awaiting == "vuln") {
                        vuln_tag=tag
                    } else if (awaiting == "sec") {
                        if (vuln_tag != "" && tag != vuln_tag) exit 1
                        vuln_tag=""
                    }
                    awaiting=""
                }
            ' "$file" ||
                fail "$file has a vulnerable/secure example with mismatched code block languages"
            cwe_rows=$(awk '
                /^## Common Weaknesses \(CWEs\)/ { in_cwe=1; next }
                /^## / { in_cwe=0 }
                in_cwe && /^\| \[CWE-/ { count++ }
                END { print count + 0 }
            ' "$file")
            min_cwes=3
            [[ "$cwe_rows" -ge "$min_cwes" ]] ||
                fail "$file has fewer than $min_cwes CWE rows ($cwe_rows)"
            scenario_count=$(awk '
                /^## Attack Scenarios/ { in_scen=1; next }
                /^## / { in_scen=0 }
                in_scen && /^[0-9]+\. / { count++ }
                END { print count + 0 }
            ' "$file")
            [[ "$scenario_count" -ge 3 ]] ||
                fail "$file has fewer than 3 attack scenarios ($scenario_count)"
            ;;
    esac

    awk '
        /^(```|~~~)/ {
            match($0, /^(`+|~+)/)
            character = substr($0, 1, 1)
            if (!width) {
                width = RLENGTH
                delimiter = character
                info = substr($0, RLENGTH + 1)
                if (info ~ /^[[:space:]]*$/) {
                    missing_lang = 1
                }
            } else if (character == delimiter && RLENGTH >= width &&
                       substr($0, RLENGTH + 1) ~ /^[[:space:]]*$/) {
                width = 0
            }
        }
        END { exit (width != 0 || missing_lang != 0) }
    ' "$file" || fail "$file has an unclosed or untagged code fence"

    while IFS= read -r target; do
        [[ -z "$target" || -f "$(dirname "$file")/$target" ]] ||
            fail "$file links to missing $target"
    done < <(
        awk '
            {
                line = $0
                while (match(line, /\]\([^)]+\)/)) {
                    target = substr(line, RSTART + 2, RLENGTH - 3)
                    line = substr(line, RSTART + RLENGTH)
                    sub(/#.*/, "", target)
                    if (target ~ /\.md$/ && target !~ /^([[:alpha:]][[:alnum:]+.-]*:|\/)/)
                        print target
                }
            }
        ' "$file"
    )
done

for file in "${docs[@]}"; do
    [[ "$file" == "README.md" ]] && continue
    grep -qF "($file)" README.md || fail "README.md does not link to $file"
done

printf 'OK\n'
