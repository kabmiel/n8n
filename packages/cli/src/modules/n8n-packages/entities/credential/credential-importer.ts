import type { SerializedCredential, SerializedCredentialData } from '@n8n/api-types';
import { CredentialsFinderService, EventService, loginIdOf } from '@n8n/backend-services';
import type { CredentialsEntity, OperationContext, User } from '@n8n/db';
import { Service } from '@n8n/di';
import { NotFoundError, UnprocessableRequestError, UnexpectedError } from '@n8n/errors';
import { isRecord } from '@n8n/utils/is-record';
import { CredentialDataError } from 'n8n-core';
import { generateNanoId } from '@n8n/utils/generate-nano-id';
import type { ICredentialDataDecryptedObject } from 'n8n-workflow';

import { CredentialsService } from '@/credentials/credentials.service';
import { CredentialTypes } from '@/credential-types';
import { getExternalSecretExpressionPaths } from '@/credentials/external-secrets.utils';
import { CredentialsOverwrites } from '@/credentials-overwrites';

import {
	credentialDiffers,
	credentialOwnerProjectId,
	isUpdateCandidate,
	mergeIntoStored,
	plannedCredentialUpdates,
} from './credential-conflict-policy';
import { keepConfirmedCredentialData } from './credential-display-controllers';
import { keepExpressionValues } from './credential-export-policy';
import { CredentialMatcherFactory } from './credential-matcher-factory';
import {
	canStayUnresolved,
	credentialBlockingFailures,
	credentialMissingModeUsesPackageData,
	credentialsToStub,
} from './credential-missing-mode';
import { resolveCredentialProperties } from './credential-shareable-values';
import type {
	CredentialBindResult,
	CredentialBindingRequest,
	CredentialImportPlan,
	CredentialMatch,
	CredentialResolution,
	CredentialResolutionFailure,
	CredentialUpdateCandidate,
	PlacedCredentialRequirement,
	SelectedCredentialPlan,
} from './credential.types';
import type { ImportBindingMap, ImportContext } from '../../n8n-packages.types';
import { mergeRequirementConsumers } from '../../spec/requirement-consumers';

@Service()
export class CredentialImporter {
	constructor(
		private readonly credentialMatcherFactory: CredentialMatcherFactory,
		private readonly credentialsService: CredentialsService,
		private readonly credentialsFinder: CredentialsFinderService,
		private readonly eventService: EventService,
		private readonly credentialsOverwrites: CredentialsOverwrites,
		private readonly credentialTypes: CredentialTypes,
	) {}

	/**
	 * Resolves which target-project credentials the package's references map to.
	 * Read-only: returns matched `successes` and unresolved `failures` without
	 * acting on the failures. Mirrors the workflow side's `plan`. Unless the conflict
	 * policy is `keep-existing`, also finds the matches the policy can update.
	 */
	async plan(
		context: ImportContext,
		request: CredentialBindingRequest,
	): Promise<CredentialImportPlan> {
		const resolution = await this.withoutAllowedUnresolved(
			request,
			await this.credentialMatcherFactory
				.getMatcher(request.matchingMode)
				.match(request.requirements, {
					projectId: context.projectId,
					user: context.user,
					credentialBindings: request.credentialBindings,
					excludePersonalRoute: request.personalRoute === 'exclude',
				}),
		);
		const stubIds = new Map(
			credentialsToStub(request.missingMode, resolution).map(({ sourceId }) => [
				sourceId,
				request.matchingMode === 'id-only' ? sourceId : generateNanoId(),
			]),
		);

		const { selected, forbidden: selectedForbidden } = await this.planSelected(context, request);
		if (request.conflictPolicy === 'keep-existing') {
			return {
				...resolution,
				stubIds,
				candidates: [],
				updates: [],
				forbidden: selectedForbidden,
				selected,
			};
		}

		const planned = await this.planUpdates(context.user, request, resolution);
		return {
			...resolution,
			stubIds,
			...planned,
			forbidden: [...planned.forbidden, ...selectedForbidden],
			selected,
		};
	}

	/**
	 * Plans the credentials that a selection names and no workflow requires. One that the project
	 * owns is updated with the name, the description and the expression values of the package. The
	 * stored secrets and settings stay. A missing credential is not created: the user creates it
	 * from the bindings screen. A credential of another project is left as it is. A package of
	 * another type adds no expressions: the stored values belong to the stored type.
	 */
	private async planSelected(
		context: ImportContext,
		request: CredentialBindingRequest,
	): Promise<{ selected: SelectedCredentialPlan; forbidden: CredentialMatch[] }> {
		const selected: SelectedCredentialPlan = {
			missing: [],
			updates: [],
			ownedElsewhere: [],
			unchanged: [],
		};
		const forbidden: CredentialMatch[] = [];
		const requested = request.selectedCredentials ?? [];
		if (requested.length === 0) return { selected, forbidden };

		const destinations = await this.findDestinations(requested.map(({ id }) => id));
		const ids = [...destinations.keys()];
		const [updatable, readable] = await Promise.all([
			this.idsWithScope(ids, context.user, 'credential:update'),
			this.idsWithScope(ids, context.user, 'credential:read'),
		]);

		for (const packageCredential of requested) {
			const outcome = await this.classifySelected(
				context.projectId,
				packageCredential,
				destinations.get(packageCredential.id),
				{ updatable, readable },
			);
			switch (outcome.bucket) {
				case 'missing':
					selected.missing.push(outcome.id);
					break;
				case 'forbidden':
					forbidden.push(outcome.match);
					break;
				case 'ownedElsewhere':
				case 'unchanged':
					selected[outcome.bucket].push(outcome.entry);
					break;
				case 'updates':
					selected.updates.push(outcome.update);
					break;
			}
		}
		return { selected, forbidden };
	}

	/** The destination credentials by id. An id that is not on this instance has no entry. */
	private async findDestinations(ids: string[]): Promise<Map<string, CredentialsEntity>> {
		const found = await Promise.all(
			ids.map(
				async (id) =>
					[id, await this.credentialsFinder.findById(id, { includeSharedProject: true })] as const,
			),
		);
		return new Map(
			found.filter((entry): entry is [string, CredentialsEntity] => entry[1] !== null),
		);
	}

	private async idsWithScope(
		ids: string[],
		user: User,
		scope: 'credential:read' | 'credential:update',
	): Promise<Set<string>> {
		return await this.credentialsFinder.findCredentialIdsWithScopeForUser(ids, user, [scope]);
	}

	/** Decides what Apply does with one selected credential. The first rule that fits wins. */
	private async classifySelected(
		projectId: string,
		packageCredential: SerializedCredential,
		destination: CredentialsEntity | undefined,
		scopes: { updatable: Set<string>; readable: Set<string> },
	): Promise<SelectedOutcome> {
		const { id, name } = packageCredential;
		if (!destination) return { bucket: 'missing', id };
		if (credentialOwnerProjectId(destination) !== projectId) {
			return { bucket: 'ownedElsewhere', entry: { id, name: destination.name } };
		}

		if (!scopes.readable.has(id)) {
			// Apply decrypts and rewrites a selected credential, so the user needs both scopes. The
			// issue carries the package name: the stored name of a credential the user cannot read
			// stays hidden.
			return { bucket: 'forbidden', match: selectedMatch(id, name) };
		}

		const expressions = selectedExpressions(packageCredential, destination);
		if (!scopes.updatable.has(id)) {
			return classifyWithoutUpdateScope(packageCredential, destination, expressions);
		}

		const differs = credentialDiffers(
			{
				name: destination.name,
				description: destination.description,
				data: await this.readStoredData(destination),
			},
			{ ...packageCredential, data: expressions },
		);
		if (!differs) return { bucket: 'unchanged', entry: { id, name } };

		return {
			bucket: 'updates',
			update: {
				sourceId: id,
				targetId: id,
				targetName: destination.name,
				targetType: destination.type,
				ownerProjectId: projectId,
				name,
				usedBy: [],
				...(expressions !== undefined ? { data: expressions } : {}),
				...(packageCredential.description !== undefined
					? { description: packageCredential.description }
					: {}),
			},
		};
	}

	/**
	 * Leaves out the failures of the credentials that the request lets stay unresolved, so that
	 * they block nothing and the import creates nothing for them. Only a credential that this
	 * instance does not hold qualifies. A reference to a credential that exists, and that the
	 * project cannot use, still blocks. A credential that the matcher found stays matched.
	 */
	private async withoutAllowedUnresolved(
		request: CredentialBindingRequest,
		resolution: CredentialResolution,
	): Promise<CredentialResolution> {
		const candidates = resolution.failures.filter((failure) =>
			canStayUnresolved(failure, request.allowUnresolvedIds),
		);
		if (candidates.length === 0) return resolution;

		// Not limited to what the user can read: the answer decides a write, and it is not reported.
		const onInstance = await this.credentialsService.findUsageScopes(
			candidates.map(({ sourceId }) => sourceId),
		);
		const allowed = new Set(candidates.filter(({ sourceId }) => !onInstance.has(sourceId)));
		return {
			...resolution,
			failures: resolution.failures.filter((failure) => !allowed.has(failure)),
		};
	}

	/**
	 * Compares each matched credential in the update scope that has a package file with its
	 * stored state. A match the user cannot update is `forbidden` instead, and is not read.
	 * Decrypted values stay in this method: the plan keeps only ids and the package payload.
	 */
	private async planUpdates(
		user: User,
		request: CredentialBindingRequest,
		resolution: CredentialResolution,
	): Promise<Pick<CredentialImportPlan, 'candidates' | 'updates' | 'forbidden'>> {
		const inScope = await this.findMatchesInUpdateScope(request, resolution);

		// Matching needs only use access. The comparison reads the stored secret, so a match in
		// scope that the user cannot update blocks without being read.
		const updatableIds =
			inScope.length > 0
				? await this.idsWithScope(
						[...new Set(inScope.map(({ match }) => match.targetId))],
						user,
						'credential:update',
					)
				: new Set<string>();
		const candidates: CredentialUpdateCandidate[] = [];
		const updates: CredentialUpdateCandidate[] = [];
		const forbidden: CredentialMatch[] = [];

		for (const entry of inScope) {
			if (!updatableIds.has(entry.match.targetId)) {
				forbidden.push(entry.match);
				continue;
			}

			const packageCredential = this.withoutSettings(
				entry.packageCredential,
				entry.destination.type,
			);
			const candidate = toUpdateCandidate({ ...entry, packageCredential });
			candidates.push(candidate);

			const differs = credentialDiffers(
				{
					name: entry.destination.name,
					description: entry.destination.description,
					data: await this.readStoredData(entry.destination),
				},
				packageCredential,
			);
			if (differs) updates.push(candidate);
		}

		return { candidates, updates, forbidden };
	}

	/** The matches that have a package file and that the update scope allows to change. */
	private async findMatchesInUpdateScope(
		request: CredentialBindingRequest,
		resolution: CredentialResolution,
	): Promise<MatchInUpdateScope[]> {
		const requirementsById = new Map(
			(request.requirements ?? []).map((requirement) => [requirement.id, requirement]),
		);
		const destinations = new Map<string, CredentialsEntity | null>();
		const inScope: MatchInUpdateScope[] = [];

		for (const [sourceId, targetId] of resolution.successes) {
			// No file means the exporting user could not read the credential: bind only.
			const packageCredential = request.packageCredentials?.get(sourceId);
			if (packageCredential === undefined) continue;

			if (!destinations.has(targetId)) {
				destinations.set(
					targetId,
					await this.credentialsFinder.findById(targetId, { includeSharedProject: true }),
				);
			}
			const destination = destinations.get(targetId);
			if (!destination || !isUpdateCandidate(destination, request.updateScope)) continue;
			const ownerProjectId = credentialOwnerProjectId(destination);
			if (ownerProjectId === undefined) continue;

			inScope.push({
				match: {
					sourceId,
					targetId,
					targetName: destination.name,
					usedBy: mergeRequirementConsumers(requirementsById.get(sourceId)?.usedBy ?? []),
				},
				packageCredential,
				destination,
				ownerProjectId,
			});
		}
		return inScope;
	}

	/**
	 * A package credential can carry settings, such as a port. An update does not apply them yet:
	 * it applies what it applied before packages carried settings, which is the expressions and the
	 * plain values that decide which expression fields show. The diff and the merge both read the
	 * result, so a changed setting is neither a difference nor a write. LIGO-1591 removes this
	 * filter and adds the choice between keeping the local value and overwriting it.
	 */
	private withoutSettings(
		packageCredential: SerializedCredential,
		destinationType: string,
	): SerializedCredential {
		if (packageCredential.data === undefined) return packageCredential;

		const { data } = keepConfirmedCredentialData(
			packageCredential.data,
			resolveCredentialProperties(this.credentialTypes, destinationType),
		);
		const { data: _all, ...rest } = packageCredential;
		return data === undefined ? rest : { ...rest, data };
	}

	/**
	 * Classifies which unresolved references block the import under the chosen
	 * missing-mode policy. Pure — the pipeline gates or reports these uniformly
	 * alongside other blocking issues.
	 */
	blockingFailures(
		request: CredentialBindingRequest,
		resolution: CredentialResolution,
	): CredentialResolutionFailure[] {
		return credentialBlockingFailures(request.missingMode, resolution);
	}

	async assertCanCreate(
		context: ImportContext,
		request: CredentialBindingRequest,
		resolution: CredentialImportPlan,
		projectPendingCreation: boolean,
	): Promise<void> {
		const toCreate = credentialsToStub(request.missingMode, resolution);
		if (toCreate.length === 0) return;

		// The import creates this project and makes the user its admin, so it has no scopes to look up yet.
		if (!projectPendingCreation) {
			await this.credentialsService.assertCanCreateInProject(context.user, context.projectId);
		}

		if (!credentialMissingModeUsesPackageData(request.missingMode)) return;

		const packageData = packageDataBySourceId(request.requirements);
		for (const { sourceId } of toCreate) {
			const data = packageData.get(sourceId);
			if (data !== undefined) {
				await this.credentialsService.validateStubCredentialData(
					data,
					context.user,
					context.projectId,
				);
			}
		}
	}

	/**
	 * Prepares each planned update without writing it, so that a validation error stops the
	 * import before its first write. Errors of `prepareUpdateData` propagate unchanged: external
	 * secrets permission and provider access, entity validation, OAuth URLs.
	 */
	async assertCanUpdate(
		context: ImportContext,
		request: CredentialBindingRequest,
		plan: CredentialImportPlan,
	): Promise<void> {
		const planned = [...plannedCredentialUpdates(request.conflictPolicy, [plan])].map(
			([, [update]]) => update,
		);
		for (const update of [...planned, ...plan.selected.updates]) {
			await this.prepareUpdate(context.user, update);
		}
	}

	async apply(
		context: ImportContext,
		request: CredentialBindingRequest,
		resolution: CredentialImportPlan,
	): Promise<CredentialBindResult> {
		const bindings: ImportBindingMap = new Map(resolution.successes);
		const matched = [...resolution.successes.keys()];
		const stubbed: string[] = [];
		const seeded: string[] = [];
		const incomplete: string[] = [];

		const packageData = credentialMissingModeUsesPackageData(request.missingMode)
			? packageDataBySourceId(request.requirements)
			: new Map<string, ICredentialDataDecryptedObject>();
		const packageDescriptions = new Map(
			(request.requirements ?? [])
				.filter(({ packageDescription }) => packageDescription !== undefined)
				.map(({ id, packageDescription }) => [id, packageDescription]),
		);

		for (const credential of credentialsToStub(request.missingMode, resolution)) {
			const { sourceId } = credential;
			const data = packageData.get(sourceId);
			const stubId = await this.createStub(context, resolution, credential, {
				data,
				description: packageDescriptions.get(sourceId),
			});

			bindings.set(sourceId, stubId);
			if (data === undefined) {
				stubbed.push(sourceId);
			} else if (request.requirements?.find(({ id }) => id === sourceId)?.packageDataIsComplete) {
				seeded.push(sourceId);
			} else {
				incomplete.push(sourceId);
			}
		}

		return { bindings, matched, stubbed, seeded, incomplete };
	}

	private async createStub(
		context: ImportContext,
		resolution: CredentialImportPlan,
		{ sourceId, type, name }: CredentialResolutionFailure,
		{
			data,
			description,
		}: { data: ICredentialDataDecryptedObject | undefined; description: string | null | undefined },
	): Promise<string> {
		const targetId = resolution.stubIds.get(sourceId);
		if (type === undefined || targetId === undefined) {
			throw new UnexpectedError(
				`Cannot create stub for credential "${sourceId}": incomplete credential plan`,
			);
		}
		const stub = await this.credentialsService.createStubCredential(
			{
				id: targetId,
				name: name ?? sourceId,
				type,
				projectId: context.projectId,
				...(data !== undefined ? { data } : {}),
				...(description !== undefined ? { description } : {}),
			},
			context.user,
		);
		return stub.id;
	}

	/**
	 * Writes the planned updates under `overwrite`, one write for each destination credential.
	 * Loads, decrypts and merges again, and skips a credential that no longer differs: another
	 * scope of the import or a concurrent edit already wrote the same values. Emits
	 * `credentials-updated` for each write. Returns the source ids of the credentials it wrote.
	 */
	async applyUpdates(
		context: ImportContext,
		request: CredentialBindingRequest,
		plan: CredentialImportPlan,
	): Promise<string[]> {
		const updated: string[] = [];

		for (const [, group] of plannedCredentialUpdates(request.conflictPolicy, [plan])) {
			if (await this.writeUpdate(context, group[0])) {
				updated.push(...group.map(({ sourceId }) => sourceId));
			}
		}

		return updated;
	}

	/** Writes one update like the credential UI. Returns false when the credential already holds it. */
	private async writeUpdate(
		context: ImportContext,
		update: CredentialUpdateCandidate,
	): Promise<boolean> {
		const prepared = await this.prepareUpdate(context.user, update);
		if (prepared === null) return false;

		// Like the credential UI route. `createEncryptedData` sets only the id, name, type and
		// data, and the update writes only the set columns: sharing, `isGlobal` and
		// `isResolvable` stay. The description changes only when the package decides it.
		const encrypted = await this.credentialsService.createEncryptedData({
			id: update.targetId,
			name: prepared.name,
			type: prepared.type,
			data: prepared.data,
		});
		if (prepared.description !== undefined) encrypted.description = prepared.description;
		const saved = await this.credentialsService.update(
			update.targetId,
			encrypted,
			{ kind: 'user', user: context.user },
			prepared.data,
			{ user: context.user },
		);
		if (saved === null) throw credentialNotFound(update);

		await this.emitCredentialUpdated(context.user, saved, prepared.data, context.ctx);
		return true;
	}

	/**
	 * Writes the selected credentials that no workflow requires. An update merges the package
	 * payload into the stored values, so a secret stays. Run after {@link planSelected} found no
	 * issue. Returns the source ids that it wrote.
	 */
	async applySelected(context: ImportContext, plan: CredentialImportPlan): Promise<string[]> {
		const updated: string[] = [];
		for (const update of plan.selected.updates) {
			if (await this.writeUpdate(context, update)) updated.push(update.sourceId);
		}
		return updated;
	}

	/**
	 * The same event as a credential save in the UI or the public API, so that its listeners
	 * (agent runtime cache, activity, log streaming, telemetry) see an import update too.
	 */
	private async emitCredentialUpdated(
		user: User,
		saved: CredentialsEntity,
		data: ICredentialDataDecryptedObject,
		ctx: OperationContext = {},
	): Promise<void> {
		this.eventService.emit('credentials-updated', {
			user,
			credentialType: saved.type,
			credentialId: saved.id,
			credentialName: saved.name,
			credentialDescriptionLength: saved.description?.length ?? 0,
			isDynamic: saved.isResolvable ?? false,
			usesExternalSecrets: getExternalSecretExpressionPaths(data).length > 0,
			jweEnabled: data.jweEnabled === true,
			supportsManagedAuth: this.credentialsOverwrites.supportsManagedAuth(saved.type),
			usesManagedAuth: this.credentialsOverwrites.usesManagedAuth(saved.type, data),
			managedAppVersion: this.credentialsOverwrites.getManagedAppVersion(saved.type, data),
			loginId: loginIdOf(ctx),
		});
	}

	/**
	 * The data that one update writes, prepared like the credential UI prepares a save. `null`
	 * when the stored credential already holds what the package writes. The decrypted data
	 * stays with the caller and is never logged.
	 */
	private async prepareUpdate(
		user: User,
		update: CredentialUpdateCandidate,
	): Promise<{
		name: string;
		type: string;
		data: ICredentialDataDecryptedObject;
		description?: string | null;
	} | null> {
		// `prepareUpdateData` reads the owner project from the `shared` relation.
		const credential = await this.credentialsFinder.findById(update.targetId, {
			includeSharedProject: true,
		});
		if (!credential) throw credentialNotFound(update);

		const stored = await this.readStoredData(credential);
		if (
			!credentialDiffers(
				{ name: credential.name, description: credential.description, data: stored },
				update,
			)
		) {
			return null;
		}

		const merged = mergeIntoStored(stored, update.data ?? {});
		delete merged.oauthTokenData;

		// The default merge, not `partial`: `partial` adds all stored values back, which also
		// keeps the token that the client-credentials decision drops. `merged` already holds
		// the stored values.
		const prepared = await this.credentialsService.prepareUpdateData(
			user,
			{
				name: update.name,
				type: credential.type,
				data: merged,
				...(update.description !== undefined ? { description: update.description } : {}),
			},
			credential,
		);
		if (!isCredentialData(prepared.data)) {
			throw new UnexpectedError(`Prepared data of credential "${credential.id}" is not an object`);
		}

		return {
			name: prepared.name,
			type: credential.type,
			data: prepared.data,
			// Undefined when the package does not decide it or the instance has descriptions off.
			...(prepared.description !== undefined ? { description: prepared.description } : {}),
		};
	}

	/**
	 * The stored data, decrypted. Unreadable data blocks the import: read as empty, it would
	 * compare as different, and the merge would replace the stored values.
	 */
	private async readStoredData(
		credential: CredentialsEntity,
	): Promise<ICredentialDataDecryptedObject> {
		try {
			return await this.credentialsService.decryptOrFail(credential);
		} catch (error) {
			if (!(error instanceof CredentialDataError)) throw error;
			throw new UnprocessableRequestError(
				`n8n cannot read the stored data of credential "${credential.name}" (${credential.id}). The import cannot compare or update it.`,
				'Fix or recreate the credential in this instance, or import with the "keep-existing" conflict policy.',
			);
		}
	}
}

type SelectedOutcome =
	| { bucket: 'missing'; id: string }
	| { bucket: 'forbidden'; match: CredentialMatch }
	| { bucket: 'ownedElsewhere' | 'unchanged'; entry: { id: string; name: string } }
	| { bucket: 'updates'; update: CredentialUpdateCandidate };

interface MatchInUpdateScope {
	match: CredentialMatch;
	packageCredential: SerializedCredential;
	destination: CredentialsEntity;
	ownerProjectId: string;
}

/** A selected credential has no workflow that uses it, so its match has no consumers. */
function selectedMatch(id: string, targetName: string): CredentialMatch {
	return { sourceId: id, targetId: id, targetName, usedBy: [] };
}

/**
 * The expressions that a plain write adds. The stored settings stay: the package settings are
 * written only with the `overwrite` decision (LIGO-1591). The stored values belong to the stored
 * type, so a package of another type adds none.
 */
function selectedExpressions(
	packageCredential: SerializedCredential,
	destination: CredentialsEntity,
): SerializedCredentialData | undefined {
	if (packageCredential.data === undefined || packageCredential.type !== destination.type) {
		return undefined;
	}
	return keepExpressionValues(packageCredential.data);
}

/**
 * A credential that the user can read but not update. The comparison reads the stored values,
 * so it is not read. The name and the description are plain values. Expressions cannot be
 * compared without a read, so a package that carries one blocks.
 */
function classifyWithoutUpdateScope(
	packageCredential: SerializedCredential,
	destination: CredentialsEntity,
	expressions: SerializedCredentialData | undefined,
): SelectedOutcome {
	const { id, name, description } = packageCredential;
	const plainDiffers =
		destination.name !== name ||
		(description !== undefined && (destination.description ?? null) !== description);
	const carriesExpressions = expressions !== undefined && Object.keys(expressions).length > 0;
	return plainDiffers || carriesExpressions
		? { bucket: 'forbidden', match: selectedMatch(id, destination.name) }
		: { bucket: 'unchanged', entry: { id, name } };
}

function toUpdateCandidate({
	match,
	packageCredential,
	destination,
	ownerProjectId,
}: MatchInUpdateScope): CredentialUpdateCandidate {
	return {
		...match,
		targetType: destination.type,
		ownerProjectId,
		name: packageCredential.name,
		...(packageCredential.data !== undefined ? { data: packageCredential.data } : {}),
		...(packageCredential.description !== undefined
			? { description: packageCredential.description }
			: {}),
	};
}

function credentialNotFound(update: CredentialUpdateCandidate): NotFoundError {
	return new NotFoundError(
		`Credential "${update.targetName}" (${update.targetId}) does not exist. The import cannot update it.`,
	);
}

/** `prepareUpdateData` returns the decrypted data in `data`, which the entity types as a string. */
function isCredentialData(data: unknown): data is ICredentialDataDecryptedObject {
	return isRecord(data);
}

/** Non-empty bundled expression data per source id; empty data means an empty stub. */
function packageDataBySourceId(
	requirements: PlacedCredentialRequirement[] | undefined,
): Map<string, ICredentialDataDecryptedObject> {
	const data = new Map<string, ICredentialDataDecryptedObject>();
	for (const requirement of requirements ?? []) {
		if (requirement.packageData !== undefined && Object.keys(requirement.packageData).length > 0) {
			// Zod-validated plain JSON is what Cipher encrypts at rest, but CredentialInformation
			// cannot type a mixed-element array, so the compatibility is asserted, not inferred.
			data.set(requirement.id, requirement.packageData as ICredentialDataDecryptedObject);
		}
	}
	return data;
}
