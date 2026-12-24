"""Delegate scoring to the pinned OWASP implementation and emit a source summary."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / 'reference'))
from aivss_calc.cli import main as reference_main
from aivss_calc.validation import validate_report


def main():
    output = StringIO()
    with redirect_stdout(output):
        code = reference_main(sys.argv[1:])
    if code:
        return code
    report = json.loads(output.getvalue())
    validate_report(report)
    summary = {key: report['scores'][key] for key in (
        'finding_id', 'path_id', 'cvss_score', 'aivss', 'aivss_min', 'aivss_max',
        'agentic_effect_class', 'evidence_incomplete', 'provisional_class',
    ) if key in report['scores']}
    summary.update({key: report[key] for key in ('finding_id', 'path_id')})
    summary['cvss_vector'] = report['cvss']['vector']
    summary['aivss_vector'] = report['agentic_ai_profile']['vector']
    summary['model_assigned'] = report['provenance']['model_assigned']
    summary['human_confirmed'] = report['provenance']['human_confirmed']
    summary['calculator_version'] = '1.5.0'
    summary['specification_version'] = '1.0'
    print('METROPOLIS_AIVSS ' + json.dumps(summary, separators=(',', ':')))
    print(output.getvalue(), end='')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
