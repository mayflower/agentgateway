import { Input } from 'antd';

import { Field, FieldGroup, SegmentedControl } from '@/components/Primitives';
import { authListValues } from '@/policies/AuthenticationFields';
import {
	type AuthorizationLocationDraft,
	authorizationLocationFrom,
	authorizationLocationToValue,
	CredentialLocationSetting
} from '@/policies/AuthorizationLocation';
import { AuthSteps, authPairs } from '@/policies/backendAuth/AuthFields';
import {
	type CacheDraft,
	CacheFields,
	type ClientAuthDraft,
	ClientAuthFields,
	cacheDraftFrom,
	cacheDraftToValue,
	clientAuthDraftFrom,
	clientAuthDraftToValue,
	type EndpointDraft,
	EndpointFields,
	endpointDraftFrom,
	endpointDraftToValue,
	TokenRequestFields,
	type TokenSourceDraft,
	TokenSourceFields,
	tokenSourceDraftFrom,
	tokenSourceDraftToValue
} from '@/policies/backendAuth/oauth';
import { DpopSetting, OptionCheckbox } from '@/policies/PolicyFormControls';
import { cleanEmpty, isRecord } from '@/policies/policyUtils';
import type { TransformationRow } from '@/policies/TransformationFields';
import type { SchemaHelp } from '@/schemaHelp';

const at = 'oauthTokenExchange';
const accessTokenType = 'urn:ietf:params:oauth:token-type:access_token';

export type OAuthTokenExchangeDraft = {
	endpoint: EndpointDraft;
	clientAuth: ClientAuthDraft;
	grantType: 'tokenExchange' | 'jwtBearer';
	subjectToken: TokenSourceDraft;
	actor: boolean;
	actorToken: TokenSourceDraft;
	// Where the actor token comes from: the incoming request, or a file the
	// gateway reads (a workload's own credential, re-read when it changes).
	actorSource: 'request' | 'file';
	actorFile: string;
	enforceMayAct: boolean;
	audiences: string[];
	scopes: string[];
	resources: string[];
	requestedTokenType: string;
	additionalParams: TransformationRow[];
	location: AuthorizationLocationDraft;
	cache: CacheDraft;
	dpop: boolean;
};

const strings = (value: unknown) =>
	Array.isArray(value) ? value.filter(item => typeof item === 'string') : [];

export function oauthTokenExchangeDraftFrom(value: unknown): OAuthTokenExchangeDraft {
	const auth = isRecord(value) ? value : {};
	const actor = isRecord(auth.actorToken) ? auth.actorToken : undefined;
	const actorToken = tokenSourceDraftFrom(actor);
	const actorFile =
		isRecord(actor?.source) && typeof actor.source.file === 'string'
			? actor.source.file
			: undefined;
	return {
		endpoint: endpointDraftFrom(auth),
		clientAuth: clientAuthDraftFrom(auth.clientAuth, 'none'),
		grantType: auth.grantType === 'jwtBearer' ? 'jwtBearer' : 'tokenExchange',
		subjectToken: tokenSourceDraftFrom(auth.subjectToken),
		actor: Boolean(actor),
		// An actor token has no default source.
		actorToken:
			actor && actorFile === undefined
				? actorToken
				: {
						...actorToken,
						source: { ...actorToken.source, mode: 'header', headerName: '', headerPrefix: '' }
					},
		actorSource: actorFile === undefined ? 'request' : 'file',
		actorFile: actorFile ?? '',
		enforceMayAct: actor?.enforceMayAct === true,
		audiences: strings(auth.audiences),
		scopes: strings(auth.scopes),
		resources: strings(auth.resources),
		requestedTokenType: typeof auth.requestedTokenType === 'string' ? auth.requestedTokenType : '',
		additionalParams: isRecord(auth.additionalParams)
			? Object.entries(auth.additionalParams).filter(
					(pair): pair is TransformationRow => typeof pair[1] === 'string'
				)
			: [],
		location: authorizationLocationFrom(auth.authorizationLocation),
		cache: cacheDraftFrom(auth.cache),
		dpop: auth.dpop === true
	};
}

export function oauthTokenExchangeDraftToValue(draft: OAuthTokenExchangeDraft): unknown {
	const exchange = draft.grantType === 'tokenExchange';
	const params = authPairs(draft.additionalParams);
	return (
		cleanEmpty({
			...endpointDraftToValue(draft.endpoint),
			clientAuth: clientAuthDraftToValue(draft.clientAuth),
			grantType: draft.grantType,
			subjectToken: tokenSourceDraftToValue(draft.subjectToken),
			actorToken:
				exchange && draft.actor
					? {
							...tokenSourceDraftToValue(draft.actorToken),
							...(draft.actorSource === 'file'
								? { source: draft.actorFile.trim() ? { file: draft.actorFile.trim() } : undefined }
								: {}),
							enforceMayAct: draft.enforceMayAct || undefined
						}
					: undefined,
			audiences: authListValues(draft.audiences),
			scopes: authListValues(draft.scopes),
			resources: authListValues(draft.resources),
			requestedTokenType: exchange ? draft.requestedTokenType.trim() : undefined,
			additionalParams: params.length ? Object.fromEntries(params) : undefined,
			authorizationLocation: authorizationLocationToValue(draft.location),
			cache: cacheDraftToValue(draft.cache),
			dpop: draft.dpop || undefined
		}) ?? {}
	);
}

export function OAuthTokenExchangeFields(props: {
	value: OAuthTokenExchangeDraft;
	help: SchemaHelp;
	onChange: (next: OAuthTokenExchangeDraft) => void;
}) {
	const draft = props.value;
	const patch = (next: Partial<OAuthTokenExchangeDraft>) => props.onChange({ ...draft, ...next });
	const tip = (path: string) => props.help.field('OAuthTokenExchangeAuth', path);
	const exchange = draft.grantType === 'tokenExchange';
	const defaultLocation =
		draft.location.mode === 'default' ||
		(draft.location.mode === 'header' &&
			draft.location.headerName.trim().toLowerCase() === 'authorization' &&
			draft.location.headerPrefix === 'Bearer ');
	return (
		<AuthSteps
			guided
			steps={[
				{
					title: 'Token endpoint',
					summary: draft.endpoint.url,
					content: (
						<EndpointFields
							value={draft.endpoint}
							help={props.help}
							at={at}
							onChange={endpoint => patch({ endpoint })}
						>
							<ClientAuthFields
								value={draft.clientAuth}
								help={props.help}
								at={at}
								onChange={clientAuth => patch({ clientAuth })}
							/>
						</EndpointFields>
					)
				},
				{
					title: 'Incoming tokens',
					summary: exchange ? 'Token exchange' : 'JWT bearer',
					content: (
						<>
							<FieldGroup
								label="Grant type"
								tooltip="Token exchange (RFC 8693) sends the incoming token as subject_token and supports an actor token. JWT bearer (RFC 7523) sends a signed JWT as assertion."
							>
								<SegmentedControl<OAuthTokenExchangeDraft['grantType']>
									ariaLabel="Grant type"
									value={draft.grantType}
									options={[
										{ value: 'tokenExchange', label: 'Token exchange' },
										{ value: 'jwtBearer', label: 'JWT bearer' }
									]}
									onChange={grantType => patch({ grantType })}
								/>
							</FieldGroup>
							<TokenSourceFields
								label="Subject token"
								tooltip={tip('subjectToken')}
								value={draft.subjectToken}
								help={props.help}
								defaultDescription={`Default: Authorization: Bearer token, sent as ${exchange ? 'subject_token' : 'assertion'}.`}
								tokenTypePlaceholder={accessTokenType}
								tokenTypeTooltip={props.help.field('TokenSpec', 'tokenType')}
								onChange={subjectToken => patch({ subjectToken })}
							/>
							{exchange ? (
								<FieldGroup label="Actor token" tooltip={tip('actorToken')}>
									<OptionCheckbox
										checked={draft.actor}
										onChange={actor => patch({ actor })}
										title="Send an actor token"
										description="Delegation: the actor acts on behalf of the subject."
									/>
								</FieldGroup>
							) : null}
							{exchange && draft.actor ? (
								<>
									<FieldGroup
										label="Actor token from"
										tooltip={props.help.field('ActorTokenSpec', 'source')}
									>
										<SegmentedControl<OAuthTokenExchangeDraft['actorSource']>
											ariaLabel="Actor token from"
											value={draft.actorSource}
											options={[
												{ value: 'request', label: 'Request', description: 'The caller sends it' },
												{
													value: 'file',
													label: 'File',
													description: "The gateway's own credential"
												}
											]}
											onChange={actorSource => patch({ actorSource })}
										/>
									</FieldGroup>
									{draft.actorSource === 'file' ? (
										<>
											<Field
												label="Actor token file"
												path={`${at}.actorToken.source.file`}
												missing={!draft.actorFile.trim()}
												hint="Read on use and re-read when the file changes, e.g. a projected service account token."
											>
												<Input
													value={draft.actorFile}
													onChange={event => patch({ actorFile: event.target.value })}
													placeholder="/var/run/secrets/tokens/actor"
												/>
											</Field>
											<Field
												label="Token type"
												tooltip={props.help.field('ActorTokenSpec', 'tokenType')}
											>
												<Input
													value={draft.actorToken.tokenType}
													onChange={event =>
														patch({
															actorToken: { ...draft.actorToken, tokenType: event.target.value }
														})
													}
													placeholder={accessTokenType}
												/>
											</Field>
										</>
									) : (
										<FieldGroup
											label="Actor token source"
											path={`${at}.actorToken.source`}
											missing={!authorizationLocationToValue(draft.actorToken.source)}
										>
											<TokenSourceFields
												label="Actor token"
												value={draft.actorToken}
												help={props.help}
												defaultDescription="Choose where the actor token is read from."
												tokenTypePlaceholder={accessTokenType}
												tokenTypeTooltip={props.help.field('ActorTokenSpec', 'tokenType')}
												onChange={actorToken => patch({ actorToken })}
											/>
										</FieldGroup>
									)}
									<OptionCheckbox
										checked={draft.enforceMayAct}
										onChange={enforceMayAct => patch({ enforceMayAct })}
										title="Enforce may_act"
										description="Require the subject's may_act claim to authorize the actor."
									/>
								</>
							) : null}
						</>
					)
				},
				{
					title: 'Token request',
					summary: authListValues(draft.scopes).join(', '),
					content: (
						<TokenRequestFields value={draft} tip={tip} onChange={patch}>
							{exchange && (
								<Field label="Requested token type" tooltip={tip('requestedTokenType')}>
									<Input
										value={draft.requestedTokenType}
										onChange={event => patch({ requestedTokenType: event.target.value })}
										placeholder="Not sent"
									/>
								</Field>
							)}
						</TokenRequestFields>
					)
				},
				{
					title: 'Backend token',
					content: (
						<>
							{!draft.dpop || !defaultLocation ? (
								<CredentialLocationSetting
									value={draft.location}
									help={props.help}
									defaultDescription="Default: Authorization: Bearer <token>"
									description="Override where the exchanged token is sent."
									allowExpression={false}
									onChange={location => patch({ location })}
								/>
							) : null}
							<DpopSetting
								checked={draft.dpop}
								disabled={!defaultLocation && !draft.dpop}
								tooltip={tip('dpop')}
								path={`${at}.dpop`}
								description={
									defaultLocation
										? 'Send the bound token in the Authorization header and sign each backend request with a DPoP proof (RFC 9449).'
										: 'Use the default credential location to enable DPoP.'
								}
								onChange={dpop => patch({ dpop })}
							/>
							<CacheFields
								value={draft.cache}
								help={props.help}
								onChange={cache => patch({ cache })}
							/>
						</>
					)
				}
			]}
		/>
	);
}
