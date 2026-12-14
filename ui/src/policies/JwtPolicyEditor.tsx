import { Button } from 'antd';
import { useContext, useState } from 'react';

import { LostFieldsWarning, UnsupportedInForm, useMergedEdits } from '@/components/EditorContracts';
import { FieldGroup } from '@/components/Primitives';
import type { JWTValidationOptions, LocalJwtConfig } from '@/gateway-config';
import {
	AuthList,
	authListValues,
	IssuerField,
	useSigningKeys,
	ValidationMode
} from '@/policies/AuthenticationFields';
import {
	type AuthorizationLocationDraft,
	authorizationLocationFrom,
	authorizationLocationToValue,
	CredentialLocationSetting
} from '@/policies/AuthorizationLocation';
import { IdentifyOnlyContext } from '@/policies/IdentifyOnly';
import { OptionCheckbox } from '@/policies/PolicyFormControls';
import { PolicySteps } from '@/policies/PolicyLayout';
import { cleanEmpty } from '@/policies/policyUtils';
import type { JwtPolicy } from '@/policies/types';
import type { SchemaHelp } from '@/schemaHelp';

type JwtMode = 'strict' | 'optional' | 'permissive';

type JwtDraft = Omit<JwtPolicy, 'location' | 'jwtValidationOptions'> & {
	location?: unknown;
	jwtValidationOptions?: {
		requiredClaims?: string[];
		requireDpop?: boolean;
	};
};

const commonClaims = ['exp', 'nbf', 'aud', 'iss', 'sub'] as const;

export function JwtPolicyEditor(props: {
	formId?: string;
	jwt: JwtDraft | null | undefined;
	help: SchemaHelp;
	saving: boolean;
	onSave: (jwt: JwtPolicy) => void;
}) {
	const identifyOnly = useContext(IdentifyOnlyContext);
	const keys = useSigningKeys(props.jwt?.jwks);
	const [step, setStep] = useState<number | null>(0);
	const [mode, setMode] = useState<JwtMode>(props.jwt?.mode ?? 'optional');
	const [location, setLocation] = useState(() => authorizationLocationFrom(props.jwt?.location));
	const [issuer, setIssuer] = useState(props.jwt?.issuer ?? '');
	const [audiences, setAudiences] = useState(props.jwt?.audiences ?? []);
	const [requiredClaims, setRequiredClaims] = useState(
		() => new Set(props.jwt?.jwtValidationOptions?.requiredClaims ?? ['exp'])
	);

	const supportsDpop = supportsRequiredDpop(location);
	const [requireDpop, setRequireDpop] = useState(
		props.jwt?.jwtValidationOptions?.requireDpop === true
	);
	const preview = buildJwtPolicy();
	const merged = useMergedEdits(props.jwt, preview);

	if (props.jwt && 'providers' in props.jwt) {
		return <UnsupportedInForm supports="a single issuer" />;
	}

	function buildJwtPolicy() {
		return {
			...(cleanEmpty({
				mode,
				location: authorizationLocationToValue(location),
				issuer,
				audiences: authListValues(audiences),
				jwks: keys.value
			}) as JwtPolicy),
			jwtValidationOptions: {
				requiredClaims: Array.from(requiredClaims),
				requireDpop
			}
		} as JwtPolicy;
	}

	function save() {
		if (requireDpop && !supportsDpop) {
			setStep(2);
			return;
		}
		if (!keys.validate()) {
			setStep(1);
			return;
		}
		props.onSave(merged.value);
	}

	return (
		<form
			id={props.formId}
			className="policy-editor-stack"
			onSubmit={event => {
				event.preventDefault();
				save();
			}}
		>
			<LostFieldsWarning lost={merged.lost} />
			{identifyOnly ? null : (
				<ValidationMode
					value={mode}
					onChange={setMode}
					tooltip={props.help.field<LocalJwtConfig>('LocalJwtConfig', 'mode')}
				/>
			)}
			<PolicySteps
				active={step}
				onChange={setStep}
				steps={[
					{
						title: 'Issuer and audiences',
						summary: issuer,
						content: (
							<>
								<IssuerField
									value={issuer}
									onChange={setIssuer}
									tooltip={props.help.field<LocalJwtConfig>('LocalJwtConfig', 'issuer')}
								/>
								<AuthList
									label="Audiences"
									noun="audience"
									tooltip={props.help.field<LocalJwtConfig>('LocalJwtConfig', 'audiences')}
									values={audiences}
									placeholder="api://gateway"
									onChange={setAudiences}
								/>
							</>
						)
					},
					{
						title: 'Signing keys',
						summary: keys.value ? keys.summary : 'Required',
						content: keys.fields(props.help.field<LocalJwtConfig>('LocalJwtConfig', 'jwks'))
					},
					{
						title: 'Advanced',
						summary: location.mode === 'default' ? '' : 'Custom credential location',
						content: (
							<>
								<FieldGroup
									label="Required claims"
									tooltip={props.help.field<JWTValidationOptions>(
										'JWTValidationOptions',
										'requiredClaims'
									)}
								>
									<div className="method-grid">
										{commonClaims.map(claim => (
											<Button
												shape="round"
												type={requiredClaims.has(claim) ? 'primary' : 'default'}
												aria-pressed={requiredClaims.has(claim)}
												key={claim}
												onClick={() => setRequiredClaims(current => toggleClaim(current, claim))}
											>
												{claim}
											</Button>
										))}
									</div>
								</FieldGroup>
								<RequireDpopSetting
									mode={mode}
									checked={requireDpop}
									supportsDpop={supportsDpop}
									tooltip={props.help.field<JWTValidationOptions>(
										'JWTValidationOptions',
										'requireDpop'
									)}
									onChange={setRequireDpop}
								/>
								{(!requireDpop || !supportsDpop) && (
									<CredentialLocationSetting
										value={location}
										help={props.help}
										defaultDescription="Default: Authorization: Bearer token"
										description="Override where this policy reads the JWT from."
										onChange={setLocation}
									/>
								)}
							</>
						)
					}
				]}
			/>
		</form>
	);
}

export function supportsRequiredDpop(location: AuthorizationLocationDraft) {
	return (
		location.mode === 'default' ||
		(location.mode === 'header' &&
			location.headerName.trim().toLowerCase() === 'authorization' &&
			location.headerPrefix.toLowerCase() === 'bearer ')
	);
}

const dpopModes = {
	strict: 'Strict · Valid DPoP token and proof required',
	optional:
		'Optional · Requests without a token allowed · Valid DPoP binding required with a token',
	permissive: 'Permissive · Failed validation does not block access'
} as const;

export function RequireDpopSetting(props: {
	mode: JwtMode;
	checked: boolean;
	supportsDpop: boolean;
	tooltip?: string;
	onChange: (checked: boolean) => void;
}) {
	return (
		<FieldGroup
			label="Proof of possession"
			tooltip={props.tooltip}
			path="jwtValidationOptions.requireDpop"
		>
			<OptionCheckbox
				checked={props.checked}
				disabled={!props.supportsDpop && !props.checked}
				onChange={props.onChange}
				title="Require DPoP"
				description={
					props.supportsDpop
						? dpopModes[props.mode]
						: 'Raw YAML → default Authorization header (Bearer prefix)'
				}
			/>
		</FieldGroup>
	);
}

function toggleClaim(values: Set<string>, value: string) {
	const next = new Set(values);
	if (next.has(value)) {
		next.delete(value);
	} else {
		next.add(value);
	}
	return next;
}
