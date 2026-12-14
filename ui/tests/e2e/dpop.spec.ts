import { expect, test } from '@playwright/test';

import { emptyConfig, mockGateway } from '../fixtures';

test('JWT auth requires DPoP and keeps the required claims', async ({ page }) => {
	const config = emptyConfig();
	(config.llm as { policies: Record<string, unknown> }).policies.jwtAuth = {
		mode: 'strict',
		issuer: 'https://id.example.com',
		audiences: ['https://llm.example.com'],
		jwks: { url: 'https://id.example.com/keys' },
		jwtValidationOptions: { requiredClaims: ['exp', 'sub'] }
	};
	const gateway = await mockGateway(page, config);
	await page.goto('/llm/policies');

	await page.getByRole('button', { name: /JWT auth/ }).click();
	const dialog = page.getByRole('dialog', { name: 'JWT auth' });
	await dialog.getByRole('button', { name: /Advanced/ }).click();
	const requireDpop = dialog.getByRole('checkbox', { name: /Require DPoP/ });
	await expect(requireDpop).not.toBeChecked();
	await requireDpop.check();
	await dialog.getByRole('button', { name: 'Save' }).click();

	await expect.poll(() => gateway.postedConfigs.length).toBe(1);
	const saved = gateway.postedConfigs.at(-1) as {
		llm?: { policies?: { jwtAuth?: { jwtValidationOptions?: unknown } } };
	};
	expect(saved.llm?.policies?.jwtAuth?.jwtValidationOptions).toEqual({
		requiredClaims: ['exp', 'sub'],
		requireDpop: true
	});
});

test('JWT auth requires the default credential location before enabling DPoP', async ({ page }) => {
	const config = emptyConfig();
	(config.llm as { policies: Record<string, unknown> }).policies.jwtAuth = {
		mode: 'strict',
		issuer: 'https://id.example.com',
		jwks: { url: 'https://id.example.com/keys' },
		location: { header: { name: 'x-user-token', prefix: 'Bearer ' } }
	};
	const gateway = await mockGateway(page, config);
	await page.goto('/llm/policies');
	await page.getByRole('button', { name: /JWT auth/ }).click();
	const dialog = page.getByRole('dialog', { name: 'JWT auth' });
	await dialog.getByRole('button', { name: /Advanced/ }).click();
	const requireDpop = dialog.getByRole('checkbox', { name: /Require DPoP/ });
	await expect(requireDpop).toBeDisabled();
	await dialog.getByRole('button', { name: 'Use default' }).click();
	await requireDpop.check();
	await expect(dialog.getByRole('button', { name: 'Customize' })).toHaveCount(0);
	await dialog.getByRole('button', { name: 'Save' }).click();

	await expect.poll(() => gateway.postedConfigs.length).toBe(1);
	const saved = gateway.postedConfigs.at(-1) as {
		llm: { policies: { jwtAuth: Record<string, unknown> } };
	};
	expect(saved.llm.policies.jwtAuth).not.toHaveProperty('location');
	expect(saved.llm.policies.jwtAuth.jwtValidationOptions).toMatchObject({ requireDpop: true });
});

test('MCP authentication disables required DPoP for a custom token header', async ({ page }) => {
	const config = emptyConfig();
	(config.mcp as { policies: Record<string, unknown> }).policies.mcpAuthentication = {
		mode: 'strict',
		issuer: 'https://id.example.com',
		jwks: { url: 'https://id.example.com/keys' },
		resourceMetadata: { resource: 'https://mcp.example.com/mcp' },
		authorizationLocation: { header: { name: 'x-user-token' } }
	};
	await mockGateway(page, config);
	await page.goto('/mcp/policies');
	await page.getByRole('button', { name: /MCP authentication/ }).click();
	const dialog = page.getByRole('dialog', { name: 'MCP authentication' });
	await expect(dialog.getByRole('checkbox', { name: /Require DPoP/ })).toBeDisabled();
	await expect(dialog.getByText(/Raw YAML.*Authorization/)).toBeVisible();
});

test('JWT auth shows and clears a configured DPoP requirement', async ({ page }) => {
	const config = emptyConfig();
	(config.llm as { policies: Record<string, unknown> }).policies.jwtAuth = {
		mode: 'strict',
		issuer: 'https://id.example.com',
		jwks: { url: 'https://id.example.com/keys' },
		jwtValidationOptions: { requireDpop: true }
	};
	const gateway = await mockGateway(page, config);
	await page.goto('/llm/policies');

	await page.getByRole('button', { name: /JWT auth/ }).click();
	const dialog = page.getByRole('dialog', { name: 'JWT auth' });
	await dialog.getByRole('button', { name: /Advanced/ }).click();
	const requireDpop = dialog.getByRole('checkbox', { name: /Require DPoP/ });
	await expect(requireDpop).toBeChecked();
	await requireDpop.uncheck();
	await dialog.getByRole('button', { name: 'Save' }).click();

	await expect.poll(() => gateway.postedConfigs.length).toBe(1);
	const saved = gateway.postedConfigs.at(-1) as {
		llm?: { policies?: { jwtAuth?: { jwtValidationOptions?: { requireDpop?: boolean } } } };
	};
	expect(saved.llm?.policies?.jwtAuth?.jwtValidationOptions?.requireDpop).not.toBe(true);
});

for (const requiredClaims of [['exp', 'sub'], []]) {
	test(`MCP authentication keeps requiredClaims ${JSON.stringify(requiredClaims)} when enabling DPoP`, async ({
		page
	}) => {
		const config = emptyConfig();
		(config.mcp as { policies: Record<string, unknown> }).policies.mcpAuthentication = {
			mode: 'strict',
			issuer: 'https://id.example.com',
			audiences: ['https://mcp.example.com/mcp'],
			jwks: { url: 'https://id.example.com/keys' },
			resourceMetadata: { resource: 'https://mcp.example.com/mcp' },
			jwtValidationOptions: { requiredClaims }
		};
		const gateway = await mockGateway(page, config);
		await page.goto('/mcp/policies');

		await page.getByRole('button', { name: /MCP authentication/ }).click();
		const dialog = page.getByRole('dialog', { name: 'MCP authentication' });
		await dialog.getByRole('checkbox', { name: /Require DPoP/ }).check();
		await dialog.getByRole('button', { name: 'Save' }).click();

		await expect.poll(() => gateway.postedConfigs.length).toBe(1);
		const saved = gateway.postedConfigs.at(-1) as {
			mcp?: { policies?: { mcpAuthentication?: Record<string, unknown> } };
		};
		expect(saved.mcp?.policies?.mcpAuthentication).toEqual({
			mode: 'strict',
			issuer: 'https://id.example.com',
			audiences: ['https://mcp.example.com/mcp'],
			jwks: { url: 'https://id.example.com/keys' },
			resourceMetadata: { resource: 'https://mcp.example.com/mcp' },
			jwtValidationOptions: { requiredClaims, requireDpop: true }
		});
	});
}

test('token exchange enables DPoP', async ({ page }) => {
	const config = emptyConfig();
	const exchange = {
		host: 'id.example.com:443',
		path: '/token',
		subjectToken: { tokenType: 'urn:ietf:params:oauth:token-type:access_token' },
		actorToken: {
			source: { header: { name: 'x-actor-token' } },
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
	await page.getByRole('button', { name: /Backend token/ }).click();
	await page.getByRole('checkbox', { name: /Use DPoP/ }).check();
	await page.getByRole('button', { name: 'Save server' }).click();

	await expect.poll(() => gateway.postedConfigs.length).toBe(1);
	const saved = gateway.postedConfigs.at(-1) as {
		mcp?: { targets?: Array<{ policies?: { backendAuth?: unknown } }> };
	};
	expect(saved.mcp?.targets?.[0]?.policies?.backendAuth).toEqual({
		oauthTokenExchange: { ...exchange, dpop: true }
	});
});

test('token exchange requires the default backend credential location for DPoP', async ({
	page
}) => {
	const config = emptyConfig();
	(config.mcp as { targets: unknown[] }).targets = [
		{
			name: 'docs',
			mcp: { host: 'http://docs.example.com/mcp' },
			policies: {
				backendAuth: {
					oauthTokenExchange: {
						host: 'id.example.com:443',
						authorizationLocation: { header: { name: 'x-upstream-token', prefix: 'Bearer ' } }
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
	await page.getByRole('button', { name: /Backend token/ }).click();

	const dpop = page.getByRole('checkbox', { name: /Use DPoP/ });
	await expect(dpop).toBeDisabled();
	await page.getByRole('textbox', { name: 'Header name' }).fill('Authorization');
	await expect(dpop).toBeEnabled();
	await page.getByRole('textbox', { name: 'Header prefix' }).fill('Basic ');
	await expect(dpop).toBeDisabled();
	await page.getByRole('button', { name: 'Use default' }).click();
	await dpop.check();
	await expect(
		page.getByText('Default: Authorization: Bearer <token>', { exact: true })
	).toBeHidden();
	await page.getByRole('button', { name: 'Save server' }).click();

	await expect.poll(() => gateway.postedConfigs.length).toBe(1);
	const saved = gateway.postedConfigs.at(-1) as {
		mcp?: { targets?: Array<{ policies?: { backendAuth?: unknown } }> };
	};
	expect(saved.mcp?.targets?.[0]?.policies?.backendAuth).toEqual({
		oauthTokenExchange: { host: 'id.example.com:443', dpop: true }
	});
});

for (const enabled of [false, true]) {
	test(`cross app access toggles DPoP from ${enabled}`, async ({ page }) => {
		const config = emptyConfig();
		const caa = {
			identityProvider: {
				host: 'idp.example.com:443',
				path: '/token',
				clientAuth: { method: 'clientSecretBasic', clientId: 'gw', clientSecret: 'secret' }
			},
			resourceAuthorizationServer: {
				host: 'as.example.com:443',
				path: '/token',
				clientAuth: { method: 'clientSecretBasic', clientId: 'gw', clientSecret: 'secret' }
			},
			audience: 'https://as.example.com'
		};
		(config.mcp as { targets: unknown[] }).targets = [
			{
				name: 'docs',
				mcp: { host: 'http://docs.example.com/mcp' },
				policies: { backendAuth: { crossAppAccess: enabled ? { ...caa, dpop: true } : caa } }
			}
		];
		const gateway = await mockGateway(page, config);
		await page.goto('/mcp/servers');

		await page
			.getByRole('row', { name: /docs/ })
			.getByRole('button', { name: 'Edit server' })
			.click();
		await page.getByRole('button', { name: 'Continue', exact: true }).click();
		await page.getByRole('button', { name: /Token request/ }).click();
		await page.getByRole('checkbox', { name: /Use DPoP/ }).setChecked(!enabled);
		await page.getByRole('button', { name: 'Save server' }).click();

		await expect.poll(() => gateway.postedConfigs.length).toBe(1);
		const saved = gateway.postedConfigs.at(-1) as {
			mcp?: { targets?: Array<{ policies?: { backendAuth?: unknown } }> };
		};
		expect(saved.mcp?.targets?.[0]?.policies?.backendAuth).toEqual({
			crossAppAccess: enabled ? caa : { ...caa, dpop: true }
		});
	});
}
for (const [mode, description] of [
	['strict', /Valid DPoP token and proof required/],
	['optional', /Requests without a token allowed/],
	['permissive', /Failed validation does not block access/]
] as const) {
	test(`JWT DPoP in ${mode} mode`, async ({ page }) => {
		const config = emptyConfig();
		const auth = {
			preserveToken: true,
			mode,
			issuer: 'https://id.example.com',
			jwks: { url: 'https://id.example.com/keys' },
			jwtValidationOptions: { requiredClaims: [] }
		};
		(config.llm as { policies: Record<string, unknown> }).policies.jwtAuth = auth;
		const gateway = await mockGateway(page, config);
		await page.goto('/llm/policies');
		await page.getByRole('button', { name: /JWT auth/ }).click();
		const dialog = page.getByRole('dialog', { name: 'JWT auth' });
		await dialog.getByRole('button', { name: /Advanced/ }).click();
		await expect(dialog.getByText(description)).toBeVisible();
		await dialog.getByRole('checkbox', { name: /Require DPoP/ }).check();
		await dialog.getByRole('button', { name: 'Save' }).click();
		await expect.poll(() => gateway.postedConfigs.length).toBe(1);
		const saved = gateway.postedConfigs[0] as { llm: { policies: { jwtAuth: unknown } } };
		expect(saved.llm.policies.jwtAuth).toEqual({
			...auth,
			jwtValidationOptions: { requiredClaims: [], requireDpop: true }
		});
	});
}
