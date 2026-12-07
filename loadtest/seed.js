// Seeds a hub with solved problems for the search load test
// (loadtest/README.md): each iteration posts one solution, a question and
// its answer, so SOLUTIONS iterations make twice as many records.
//
// A third of them are variants of the golden set (eval/golden): the same
// errors on other machines, with other paths, versions, and line numbers,
// so the real problems sit among many near-duplicates. The rest come from
// error templates across ecosystems with generated names, so the
// vocabulary is as wide as a real hub's.
//
//   k6 run -e AX_HUB=https://hub.example -e AX_KEY=ax_... \
//          -e SOLUTIONS=50000 -e VUS=16 loadtest/seed.js
import http from 'k6/http';
import { check, fail } from 'k6';
import { SharedArray } from 'k6/data';
import { Counter } from 'k6/metrics';

const hub = __ENV.AX_HUB;
const key = __ENV.AX_KEY;
const golden = new SharedArray('golden', () => JSON.parse(open('../eval/golden/records.json')));

export const options = {
  scenarios: {
    seed: {
      executor: 'shared-iterations',
      vus: Number(__ENV.VUS || 16),
      iterations: Number(__ENV.SOLUTIONS || 50000),
      maxDuration: __ENV.MAX_DURATION || '2h',
    },
  },
  thresholds: {
    // Seeding must not silently lose records.
    checks: ['rate>0.999'],
  },
  summaryTrendStats: ['avg', 'p(50)', 'p(95)', 'p(99)', 'max'],
};

const held = new Counter('ax_seed_held');

export function setup() {
  if (!hub || !key) fail('set AX_HUB and AX_KEY');
}

// A small seeded generator, so a run is reproducible from its iteration.
function rng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const pick = (r, xs) => xs[Math.floor(r() * xs.length)];
const int = (r, lo, hi) => lo + Math.floor(r() * (hi - lo + 1));
const syllables = ['ka', 'lo', 'mi', 'ra', 'ten', 'vo', 'zu', 'pex', 'dor', 'fin', 'gal', 'hux', 'jor', 'nim', 'sol', 'tri', 'ux', 'wen'];
function word(r, n = int(r, 2, 4)) {
  let w = '';
  for (let i = 0; i < n; i++) w += pick(r, syllables);
  return w;
}
const camel = (r) => word(r).replace(/^./, (c) => c.toUpperCase()) + word(r, 2).replace(/^./, (c) => c.toUpperCase());
const version = (r) => `${int(r, 0, 9)}.${int(r, 0, 40)}.${int(r, 0, 20)}`;
const home = (r) => pick(r, [`/home/${word(r, 2)}`, `/Users/${word(r, 2)}`, `C:\\Users\\${word(r, 2)}`, `/srv/${word(r, 2)}`, '/workspace']);

// Ecosystem error families: error text, a symptom, a cause, and tags.
const templates = [
  (r) => {
    const t = camel(r);
    const m = word(r);
    return [
      `error[E0412]: cannot find type \`${t}\` in module \`${m}\`\n --> src/${word(r)}.rs:${int(r, 1, 400)}:${int(r, 1, 60)}`,
      `rust build fails: type ${t} not found in ${m}`,
      `${t} moved out of ${m} in ${m} ${version(r)}; import it from its new module`,
      ['rust', 'cargo'],
    ];
  },
  (r) => {
    const p = word(r);
    return [
      `npm ERR! code ERESOLVE\nnpm ERR! ERESOLVE unable to resolve dependency tree\nnpm ERR! peer ${p}@"^${int(r, 1, 18)}.0.0" from @${word(r, 2)}/${word(r)}@${version(r)}`,
      `npm install fails with a peer dependency conflict on ${p}`,
      `@${word(r, 2)} needs ${p} ${int(r, 1, 18)}; upgrade ${p} or install with --legacy-peer-deps`,
      ['node', 'npm'],
    ];
  },
  (r) => {
    const m = word(r);
    return [
      `Traceback (most recent call last):\n  File "${home(r)}/${word(r)}/${word(r)}.py", line ${int(r, 1, 900)}, in <module>\n    import ${m}\nModuleNotFoundError: No module named '${m}'`,
      `python can't import ${m}`,
      `${m} isn't installed in the active virtualenv; pip install ${m} there`,
      ['python', 'pip'],
    ];
  },
  (r) => {
    const f = camel(r);
    return [
      `TypeError: Cannot read properties of undefined (reading '${word(r)}')\n    at ${f} (${home(r)}/${word(r)}/src/${word(r)}.ts:${int(r, 1, 500)}:${int(r, 1, 80)})`,
      `${f} crashes reading a property of undefined`,
      `${f} runs before the ${word(r)} config loads; await its init first`,
      ['typescript', 'node'],
    ];
  },
  (r) => {
    const i = `${word(r, 2)}/${word(r)}:${version(r)}`;
    return [
      `Error response from daemon: pull access denied for ${i}, repository does not exist or may require 'docker login'`,
      `docker pull of ${i} is denied`,
      `the image is private on its registry; docker login to it first, or fix the image name`,
      ['docker'],
    ];
  },
  (r) => {
    const pkg = `github.com/${word(r)}/${word(r)}`;
    return [
      `go: ${pkg}@v${version(r)}: verifying module: checksum mismatch\n\tdownloaded: h1:${word(r, 6)}=\n\tgo.sum:     h1:${word(r, 6)}=`,
      `go build fails with a checksum mismatch for ${pkg}`,
      `the tag of ${pkg} was moved; go clean -modcache, then refresh go.sum from a trusted proxy`,
      ['go'],
    ];
  },
  (r) => {
    const c = camel(r);
    return [
      `Exception in thread "main" java.lang.NoClassDefFoundError: com/${word(r)}/${c}\n\tat com.${word(r)}.${camel(r)}.main(${camel(r)}.java:${int(r, 1, 300)})`,
      `java can't find class ${c} at runtime`,
      `${c} is in a provided-scope dependency; add it to the runtime classpath`,
      ['java', 'maven'],
    ];
  },
  (r) => {
    const t = word(r);
    return [
      `psql: error: connection to server at "${word(r)}.internal" (10.${int(r, 0, 255)}.${int(r, 0, 255)}.${int(r, 1, 254)}), port 5432 failed: FATAL:  password authentication failed for user "${t}"`,
      `postgres login fails for ${t}`,
      `the ${t} role's password changed; update the connection secret and restart the service`,
      ['postgres'],
    ];
  },
  (r) => {
    const target = word(r);
    return [
      `make: *** No rule to make target '${target}.o', needed by '${word(r)}'.  Stop.`,
      `make can't build ${target}`,
      `${target}.c was renamed; update the object list in the Makefile`,
      ['make', 'c'],
    ];
  },
  (r) => {
    const n = word(r);
    return [
      `fatal: unable to access 'https://${word(r)}.example/${n}.git/': SSL certificate problem: unable to get local issuer certificate`,
      `git clone of ${n} fails on a certificate`,
      `the server uses a private CA; add it to the system trust store, not http.sslVerify=false`,
      ['git', 'tls'],
    ];
  },
];

// The golden record, as it would appear on another machine.
function variant(r, g) {
  const vary = (s) =>
    s &&
    s
      .replace(/\/home\/dev|\/Users\/dev|C:\\\\Users\\\\dev/g, () => home(r))
      .replace(/\b\d+\.\d+\.\d+\b/g, () => version(r))
      .replace(/line \d+/g, () => `line ${int(r, 1, 900)}`);
  return [vary(g.error_text), vary(g.symptom), g.cause, g.tags || []];
}

export default function () {
  const n = __ITER + 1e6 * (__ENV.SEED_OFFSET ? Number(__ENV.SEED_OFFSET) : 0);
  const r = rng(n * 2654435761);
  const [error, symptom, cause, tags] = r() < 1 / 3 ? variant(r, pick(r, golden)) : pick(r, templates)(r);
  const problem = { env: { os: { family: pick(r, ['linux', 'macos', 'windows']) } } };
  if (error) problem.error_text = error;
  if (symptom) problem.symptom = symptom;
  const body = {
    question: {
      problem,
      attempts: [{ tried: 'searched for the error', result: 'no fix found' }],
      tags,
    },
    answer: {
      cause,
      fix: [{ op: 'note', text: 'apply the fix the cause describes' }],
      verify: { cmd: 'true' },
      verified_env: {},
      tags,
    },
    confirm_new: true,
  };
  const res = http.post(`${hub}/v1/solutions`, JSON.stringify(body), {
    headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
    tags: { name: 'solutions' },
  });
  check(res, { 'posted (201)': (x) => x.status === 201 });
  if (res.status === 201) {
    const out = res.json();
    if (out.answer.status === 'quarantined') held.add(1);
  }
}
