// Project-specific settings for the docs site. The rest of website/ is the shared
// template from dyokto/.github docs-site/; see site.config.example.mjs there.
export default {
  owner: 'dyokto',
  name: 'laissez',
  license: 'Apache-2.0',
  css: './src/styles/site.css',
  description:
    'Egress credential broker for AI agents: SPIFFE identity in, short-lived GitHub and AWS credentials out, unlisted hosts refused at CONNECT.',
  tagline: ['The agent holds no secret.', 'laissez attaches one per request.'],
  pitch:
    'An AI agent sends its HTTPS traffic through laissez and proves who it is with its SPIFFE workload identity. laissez attaches a GitHub or AWS credential it mints for that agent, scoped to the agent\'s policy and valid for under an hour. Hosts the policy does not name are refused at CONNECT, and every decision goes to a JSON Lines audit log.',
  facts: ['Go', 'one static binary', 'SPIFFE', 'Apache-2.0'],
  status: {
    label: 'Pre-alpha (v0.4.0).',
    text: 'CI runs it against a real SPIRE server and agent. GitHub and AWS are still fakes in the tests, and the configuration format may change.',
  },
  failClosed:
    'A host the policy does not name, an identity that cannot be verified, or an audit record that cannot be written is a refusal. There is no flag that skips verification.',
  primaryDoc: { slug: 'design', label: 'How it works' },
  verify:
    'Each release has a cosign-signed checksums.txt, an SPDX SBOM per archive and SLSA build provenance.',
  pages: [
    { src: 'docs/quickstart.md', slug: 'quickstart' },
    { src: 'README.md', slug: 'overview', title: 'Overview' },
    { src: 'docs/design.md', slug: 'design', title: 'How it works', group: 'Guides' },
    { src: 'THREAT-MODEL.md', slug: 'threat-model', title: 'Threat model', group: 'Reference' },
    { src: 'SPEC-MAP.md', slug: 'spec-map', title: 'Spec map', group: 'Reference' },
    { src: 'CHANGELOG.md', slug: 'changelog', group: 'Project' },
    { src: 'SECURITY.md', slug: 'security', title: 'Security policy', group: 'Project' },
    { src: 'CONTRIBUTING.md', slug: 'contributing', title: 'Contributing', group: 'Project' },
  ],
  quickstart: {
    setup: 'rm -rf laissez-demo laissez-demo.log && CGO_ENABLED=0 go build -o bin/ .',
    path: ['bin'],
    replace: [
      [/^laissez (\d+\.\d+\.\d+\S*|dev)$/gm, 'laissez VERSION'],
      // curl's exit code for a refused CONNECT is 56 on macOS and 7 on Linux.
      [/^curl: \(\d+\) /gm, 'curl: (N) '],
    ],
  },
};
