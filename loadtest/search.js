// The search load test (loadtest/README.md): labeled queries from the
// golden set (eval/golden/queries.json) at a fixed arrival rate.
//
//   MODE=full: the search agents run (`/v1/search`, MCP `search`), over
//              kept-alive connections. Budget: p95 under 150 ms
//              (ADR-0016).
//   MODE=hook: what `ax hooks` sends after a failed command: the error
//              text only, hook mode, one result, on a new connection each
//              time (a hook is a new process). Budget: p95 under 500 ms,
//              the hook's own timeout, connection and TLS included
//              (ADR-0011).
//
//   k6 run -e AX_HUB=https://hub.example -e AX_KEY=ax_... -e MODE=full \
//          -e RATE=20 -e DURATION=3m loadtest/search.js
import http from 'k6/http';
import { check, fail } from 'k6';
import { SharedArray } from 'k6/data';

const hub = __ENV.AX_HUB;
const key = __ENV.AX_KEY;
const mode = __ENV.MODE || 'full';
const budget = { full: 150, hook: 500 }[mode];

// Hooks search only error text: the variants and tails of real errors.
const queries = new SharedArray(`queries-${mode}`, () =>
  JSON.parse(open('../eval/golden/queries.json'))
    .filter((q) => mode === 'full' || q.kind === 'error_variant' || q.kind === 'error_tail')
    .map((q) => q.q),
);

export const options = {
  scenarios: {
    search: {
      executor: 'constant-arrival-rate',
      rate: Number(__ENV.RATE || 20),
      timeUnit: '1s',
      duration: __ENV.DURATION || '3m',
      preAllocatedVUs: Number(__ENV.VUS || 50),
      maxVUs: Number(__ENV.MAX_VUS || 200),
    },
  },
  // A hook is a new process: a new connection and TLS handshake each time.
  noConnectionReuse: mode === 'hook',
  thresholds: {
    [`http_req_duration{mode:${mode}}`]: [`p(95)<${budget}`],
    [`http_req_failed{mode:${mode}}`]: ['rate<0.01'],
    // Every request was sent: the hub kept up with the arrival rate.
    dropped_iterations: ['count==0'],
  },
  summaryTrendStats: ['avg', 'p(50)', 'p(90)', 'p(95)', 'p(99)', 'max'],
};

export function setup() {
  if (!hub || !key) fail('set AX_HUB and AX_KEY');
  if (!budget) fail('MODE must be full or hook');
}

export default function () {
  const query = queries[Math.floor(Math.random() * queries.length)];
  const body =
    mode === 'hook'
      ? { query, env: { os: { family: 'linux' } }, limit: 1, mode: 'hook' }
      : { query, env: { os: { family: 'linux' } } };
  const res = http.post(`${hub}/v1/search`, JSON.stringify(body), {
    headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
    tags: { mode, name: `search-${mode}` },
    timeout: mode === 'hook' ? '2s' : '10s',
  });
  check(res, { 'searched (200)': (x) => x.status === 200 });
}
