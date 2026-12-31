// Public Markdown inputs only. Keep scripts/ci-filter.sh in step with this list.
export const guides = [
	{
		slug: 'self-hosting',
		label: 'Self-hosting',
		description: 'Set up a server with Docker Compose or systemd, sign in and rehearse recovery.'
	},
	{
		slug: 'deploying',
		label: 'Windows installation',
		description: 'Verify the package and install the agent on a disposable Windows PC.'
	},
	{
		slug: 'signing',
		label: 'Signing scripts',
		description: 'Set up tenant trust, sign a script and manage operator keys.'
	},
	{
		slug: 'architecture',
		label: 'Architecture',
		description: 'Follow a request from the console to the Windows service and back.'
	},
	{
		slug: 'security',
		label: 'Security',
		description: 'Look up request limits, permissions, session rules and recovery controls.'
	}
];
export const repository = 'https://github.com/dunamismax/ownrmm';
