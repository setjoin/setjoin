"""Merge supplemental HTTP cases without rewriting other owners' qualification."""
import json
from pathlib import Path
root = Path(__file__).resolve().parents[4]
path = root / 'server/tests/conformance/route-catalog.json'
catalog = json.loads(path.read_text())
gateway = 'server/bins/gateway/src/'
domains = 'server/crates/domains/'
for route_path, target, module, cases, sources in [
    (
        '/api/discover', 'suite_serial_platform', 'static2_discovery',
        [(name, 'discovery_' + name.replace('-', '_') + '_matches_frozen_go')
         for name in ['srv', 'mx', 'compressed', 'private', 'numeric', 'no-jmap',
                      'oversize', 'redirect', 'cache']],
        [gateway + 'surface.rs', domains + 'platform/src/discovery.rs'],
    ),
    (
        '/health', 'suite_static_misc', 'static2_health',
        [(name, 'health_' + name + '_http_matches_frozen_go')
         for name in ['none', 'sfu', 'egress', 'asr']],
        [gateway + 'surface.rs', domains + 'static/src/health.rs',
         gateway + 'platform.rs', domains + 'platform/src/http/mod.rs',
         domains + 'meet/src/livekit.rs', gateway + 'health_alerts.rs',
         domains + 'platform/src/health_alerts.rs'],
    ),
]:
    suite = next(s for s in catalog['routes'] if s['listener']=='gateway' and s['method']=='GET' and s['path']==route_path and not s.get('command'))
    suite['handler_sources'] = list(dict.fromkeys(suite.get('handler_sources', []) + sources))
    for name, test in cases:
        golden = f'server/tests/conformance/static2/{"discovery" if route_path=="/api/discover" else "health-http"}-{name}.json'
        entry = next((c for c in suite['cases'] if c['golden']==golden), None)
        if entry is None:
            entry = dict(kind='static2-'+name,golden=golden)
            suite['cases'].append(entry)
        entry['replay'] = dict(package='setjoin-gateway',target=target,test=f'{module}::{test}')
path.write_text(json.dumps(catalog,indent=2)+'\n')
