import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  site: 'https://dshakes.github.io',
  base: '/halos',
  integrations: [
    starlight({
      title: 'Halos',
      description:
        'Ship AI coding tools like you ship software: versioned, signed, ring-deployed, and proven by evals.',
      logo: { light: './src/assets/logo-light.svg', dark: './src/assets/logo-dark.svg' },
      favicon: '/favicon.svg',
      head: [
        { tag: 'meta', attrs: { property: 'og:image', content: 'https://dshakes.github.io/halos/og.png' } },
        { tag: 'meta', attrs: { property: 'og:image:width', content: '1200' } },
        { tag: 'meta', attrs: { property: 'og:image:height', content: '630' } },
        { tag: 'meta', attrs: { name: 'twitter:image', content: 'https://dshakes.github.io/halos/og.png' } },
      ],
      expressiveCode: {
        themes: ['github-dark-default', 'github-light'],
        styleOverrides: {
          borderRadius: '12px',
          borderColor: 'var(--sl-color-hairline-light)',
          codeFontFamily: 'var(--sl-font-mono)',
          codeFontSize: '0.86rem',
          codeLineHeight: '1.7',
          uiFontFamily: 'var(--sl-font)',
          // Warm ink / paper instead of GitHub's blue-black, to match the Eclipse tokens.
          codeBackground: ({ theme }) => (theme.type === 'dark' ? '#0e0e12' : '#fffdf9'),
          frames: {
            shadowColor: 'transparent',
            frameBoxShadowCssValue: 'none',
            editorTabBarBackground: ({ theme }) => (theme.type === 'dark' ? '#121217' : '#f3ece0'),
            editorActiveTabBackground: ({ theme }) => (theme.type === 'dark' ? '#0e0e12' : '#fffdf9'),
            terminalTitlebarBackground: ({ theme }) => (theme.type === 'dark' ? '#121217' : '#f3ece0'),
            terminalBackground: ({ theme }) => (theme.type === 'dark' ? '#0e0e12' : '#fffdf9'),
          },
        },
      },
      social: [
        { icon: 'github', label: 'GitHub', href: 'https://github.com/dshakes/halos' },
      ],
      editLink: {
        baseUrl: 'https://github.com/dshakes/halos/edit/main/docs/',
      },
      customCss: [
        '@fontsource-variable/inter/wght.css',
        '@fontsource-variable/jetbrains-mono/wght.css',
        '@fontsource-variable/sora/wght.css',
        './src/styles/tokens.css',
        './src/styles/custom.css',
      ],
      components: { SiteTitle: './src/components/SiteTitle.astro' },
      // Start here -> Getting started -> Concepts -> Guides -> Reference -> ADRs.
      // Every page is listed exactly once; new pages must be added here or they are orphans.
      sidebar: [
        { slug: 'getting-started/start-here' },
        {
          label: 'Getting started',
          items: [
            { slug: 'getting-started/install', label: 'Install halo' },
            { slug: 'getting-started/playground', label: 'Try it: the playground' },
            { slug: 'tutorials/first-10-minutes', label: 'Your first 10 minutes' },
            { slug: 'getting-started/quickstart', label: 'Quickstart by hand' },
            { slug: 'getting-started/introduction', label: 'What Halos is' },
            { slug: 'examples', label: 'Example policy repos' },
          ],
        },
        {
          label: 'Concepts',
          items: [
            'concepts/how-it-works',
            'concepts/architecture',
            'concepts/policy-model',
            'concepts/simple-mode',
            'concepts/rings-and-releases',
            'concepts/rollouts',
            'concepts/experiments',
            'concepts/toggles',
            'concepts/org-hierarchy',
            'concepts/evals',
            'concepts/shadow-traffic',
            'concepts/delivery',
            'concepts/self-service-portal',
            'concepts/evidence-plane',
            'concepts/security-model',
            'concepts/stack-agnostic',
            {
              label: 'Architecture deep dive',
              collapsed: true,
              items: ['architecture/enterprise', 'architecture/components', 'architecture/low-level-design', 'architecture/tech-stack'],
            },
          ],
        },
        {
          label: 'Guides',
          items: [
            {
              label: 'Tutorials',
              items: [
                { slug: 'tutorials', label: 'All tutorials' },
                'tutorials/claude-code-upgrade',
                'tutorials/canary-a-model',
                'tutorials/kill-a-bad-change',
                'tutorials/add-a-toggle',
                'tutorials/gate-upgrades-on-evals',
              ],
            },
            {
              label: 'Roll out',
              items: [
                'guides/run-any-agent',
                'guides/reliable-upgrades',
                'guides/gitlab-and-ghes',
                'guides/cli-upgrade-ab',
                'guides/model-upgrade-canary',
                'guides/delivery-roi',
                'guides/testing-policy',
                'guides/writing-evals',
                'guides/agentic-operations',
                'guides/policy-copilot',
              ],
            },
            {
              label: 'Deliver to machines',
              items: ['guides/dev-containers', 'guides/coder-workspaces', 'guides/laptops-mdm', 'guides/ci-and-cloud-agents', 'guides/cloud-agents', 'guides/agent-identity', 'guides/agent-supply-chain', 'guides/mcp-registry', 'guides/mcp-tool-pinning', 'guides/egress-and-sandbox'],
            },
            {
              label: 'Run the gateway',
              items: ['guides/bedrock-via-kong', 'guides/direct-anthropic', 'guides/provider-smoke', 'guides/cost-budgets', 'guides/dlp'],
            },
            {
              label: 'Operate',
              items: ['guides/production-deployment', 'guides/operations', 'guides/backup-and-restore', 'guides/air-gapped-install', 'guides/admin-access', 'guides/delegated-administration', 'guides/key-management', 'guides/fips', 'guides/sso-entra', 'guides/sso-okta', 'guides/sso-saml', 'guides/siem-export', 'guides/notifications', 'guides/session-ledger', 'guides/terraform-provider', 'guides/scim-provisioning', 'guides/vendor-admin-sync', 'guides/change-governance', 'guides/new-harness-adapter'],
            },
          ],
        },
        {
          label: 'Compliance',
          items: ['compliance/control-mapping', 'compliance/data-flow-and-pii', 'compliance/security-overview'],
        },
        {
          label: 'Reference',
          items: [
            {
              label: 'CLI',
              collapsed: true,
              items: [{ autogenerate: { directory: 'reference/cli' } }],
            },
            {
              label: 'Policy files',
              collapsed: true,
              items: [{ autogenerate: { directory: 'reference/policy' } }],
            },
            'reference/policy-schema',
            'reference/api',
            'reference/gateway-headers',
            'reference/metrics',
            'reference/binaries',
            'reference/harness-matrix',
            'reference/compatibility',
            'reference/enterprise-controls',
            'reference/path-to-1-0',
            'reference/support-policy',
            'reference/threat-model',
            'reference/comparison',
            'reference/faq',
          ],
        },
        {
          label: 'ADRs',
          collapsed: true,
          items: [{ autogenerate: { directory: 'adr' } }],
        },
      ],
    }),
  ],
});
