import { expect, test } from '@playwright/test';

import { emptyConfig, mockGateway } from '../fixtures';

test('token exchange shows an actor token file', async ({ page }) => {
	const config = emptyConfig();
	const exchange = {
		host: 'id.example.com:443',
		path: '/token',
		subjectToken: { tokenType: 'urn:ietf:params:oauth:token-type:access_token' },
		actorToken: {
			source: { file: '/var/run/secrets/tokens/actor' },
			tokenType: 'urn:ietf:params:oauth:token-type:jwt',
			enforceMayAct: true
		},
		resources: ['https://docs.example.com/mcp']
	};
	(config.mcp as { targets: unknown[] }).targets = [
		{
			name: 'docs',
			mcp: { host: 'http://docs.example.com/mcp' },
			policies: { backendAuth: { oauthTokenExchange: exchange } }
		}
	];
	const gateway = await mockGateway(page, config);
	await page.goto('/mcp/servers');

	await page
		.getByRole('row', { name: /docs/ })
		.getByRole('button', { name: 'Edit server' })
		.click();
	await page.getByRole('button', { name: 'Continue', exact: true }).click();
	await page.getByRole('button', { name: /Incoming tokens/ }).click();
	await expect(page.getByRole('radio', { name: /File/ })).toBeChecked();
	await expect(page.getByLabel('Actor token file')).toHaveValue('/var/run/secrets/tokens/actor');
	await page.getByLabel('Actor token file').fill('/var/run/secrets/tokens/next');
	await page.getByRole('button', { name: 'Save server' }).click();

	await expect.poll(() => gateway.postedConfigs.length).toBe(1);
	const saved = gateway.postedConfigs.at(-1) as {
		mcp?: { targets?: Array<{ policies?: { backendAuth?: unknown } }> };
	};
	expect(saved.mcp?.targets?.[0]?.policies?.backendAuth).toEqual({
		oauthTokenExchange: {
			...exchange,
			actorToken: { ...exchange.actorToken, source: { file: '/var/run/secrets/tokens/next' } }
		}
	});
});

test('token exchange switches the actor token to a file', async ({ page }) => {
	const config = emptyConfig();
	(config.mcp as { targets: unknown[] }).targets = [
		{
			name: 'docs',
			mcp: { host: 'http://docs.example.com/mcp' },
			policies: {
				backendAuth: {
					oauthTokenExchange: {
						host: 'id.example.com:443',
						actorToken: { source: { header: { name: 'x-actor-token' } } }
					}
				}
			}
		}
	];
	const gateway = await mockGateway(page, config);
	await page.goto('/mcp/servers');

	await page
		.getByRole('row', { name: /docs/ })
		.getByRole('button', { name: 'Edit server' })
		.click();
	await page.getByRole('button', { name: 'Continue', exact: true }).click();
	await page.getByRole('button', { name: /Incoming tokens/ }).click();
	await page.getByText('File', { exact: true }).click();
	await page.getByLabel('Actor token file').fill('/var/run/secrets/tokens/actor');
	await page.getByRole('button', { name: 'Save server' }).click();

	await expect.poll(() => gateway.postedConfigs.length).toBe(1);
	const saved = gateway.postedConfigs.at(-1) as {
		mcp?: { targets?: Array<{ policies?: { backendAuth?: unknown } }> };
	};
	expect(saved.mcp?.targets?.[0]?.policies?.backendAuth).toEqual({
		oauthTokenExchange: {
			host: 'id.example.com:443',
			actorToken: { source: { file: '/var/run/secrets/tokens/actor' } }
		}
	});
});

for (const transition of ['header', 'missing', 'round trip'] as const) {
	test(`actor request source – ${transition}`, async ({ page }) => {
		const config = emptyConfig();
		const header = { header: { name: 'x-delegator' } };
		const attributes =
			transition === 'round trip'
				? {}
				: {
						tokenType: 'urn:ietf:params:oauth:token-type:jwt',
						enforceMayAct: true
					};
		const exchange = {
			host: 'id.example.com:443',
			actorToken: {
				...attributes,
				source: transition === 'round trip' ? header : { file: '/run/actor' }
			}
		};
		(config.mcp as { targets: unknown[] }).targets = [
			{
				name: 'docs',
				mcp: { host: 'http://docs.example.com/mcp' },
				policies: { backendAuth: { oauthTokenExchange: exchange } }
			}
		];
		const gateway = await mockGateway(page, config);
		await page.goto('/mcp/servers');
		await page
			.getByRole('row', { name: /docs/ })
			.getByRole('button', { name: 'Edit server' })
			.click();
		await page.getByRole('button', { name: 'Continue', exact: true }).click();
		await page.getByRole('button', { name: /Incoming tokens/ }).click();
		if (transition === 'round trip') {
			await page.getByText('File', { exact: true }).click();
			await page.getByLabel('Actor token file').fill('/run/other');
		}
		await page.getByText('Request', { exact: true }).click();
		const name = page.getByLabel('Header name', { exact: true });
		await expect(name).toHaveValue(transition === 'round trip' ? 'x-delegator' : '');
		if (transition === 'header') await name.fill('x-delegator');
		await page.getByRole('button', { name: 'Save server' }).click();
		if (transition === 'missing') {
			await expect(
				page.locator('.field.invalid').filter({ hasText: 'Actor token source' }).first()
			).toBeVisible();
			expect(gateway.postedConfigs).toHaveLength(0);
			return;
		}
		await expect.poll(() => gateway.postedConfigs.length).toBe(1);
		const saved = gateway.postedConfigs[0] as {
			mcp: { targets: Array<{ policies: { backendAuth: unknown } }> };
		};
		expect(saved.mcp.targets[0].policies.backendAuth).toEqual({
			oauthTokenExchange: { ...exchange, actorToken: { ...attributes, source: header } }
		});
	});
}

for (const edit of ['enable', 'path', 'disable'] as const) {
	test(`DPoP and file actor – ${edit}`, async ({ page }) => {
		const config = emptyConfig();
		const exchange = {
			host: 'id.example.com:443',
			path: '/token',
			audiences: ['service'],
			policies: { requestHeaderModifier: { remove: ['x-extra'] } },
			actorToken: {
				source: { file: '/run/actor' },
				tokenType: 'urn:ietf:params:oauth:token-type:jwt',
				enforceMayAct: true
			}
		};
		(config.mcp as { targets: unknown[] }).targets = [
			{
				name: 'docs',
				mcp: { host: 'http://docs.example.com/mcp' },
				policies: {
					backendAuth: {
						oauthTokenExchange: edit === 'enable' ? exchange : { ...exchange, dpop: true }
					}
				}
			}
		];
		const gateway = await mockGateway(page, config);
		await page.goto('/mcp/servers');
		await page
			.getByRole('row', { name: /docs/ })
			.getByRole('button', { name: 'Edit server' })
			.click();
		await page.getByRole('button', { name: 'Continue', exact: true }).click();
		await page
			.getByRole('button', { name: edit === 'path' ? /Incoming tokens/ : /Backend token/ })
			.click();
		if (edit === 'path') await page.getByLabel('Actor token file').fill('/run/next');
		else await page.getByRole('checkbox', { name: /Use DPoP/ }).setChecked(edit === 'enable');
		await page.getByRole('button', { name: 'Save server' }).click();
		await expect.poll(() => gateway.postedConfigs.length).toBe(1);
		const saved = gateway.postedConfigs[0] as {
			mcp: { targets: Array<{ policies: { backendAuth: unknown } }> };
		};
		expect(saved.mcp.targets[0].policies.backendAuth).toEqual({
			oauthTokenExchange: {
				...exchange,
				...(edit === 'disable' ? {} : { dpop: true }),
				actorToken: {
					...exchange.actorToken,
					source: { file: edit === 'path' ? '/run/next' : '/run/actor' }
				}
			}
		});
	});
}
