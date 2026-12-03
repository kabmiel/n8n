# Promotions

Promotions move the work of team projects from one n8n instance to another through a Git branch. This file names the concepts that the module uses.

## Language

**Promote**:
The step that writes resources of this instance to the branch.
_Avoid_: Push, export

**Apply**:
The step that writes resources from the branch to this instance.
_Avoid_: Pull, import

**Whole-instance Promote**:
A Promote of every team project at once, which replaces the whole package on the branch.
_Avoid_: Full push, instance push

**Owner project**:
The project that holds the `credential:owner` sharing of a credential.
_Avoid_: Home project

**Selectable credential**:
A credential that a team project owns, that is not instance-scoped, and that the promoting user can read.
_Avoid_: Promotable credential, project credential

**Setting**:
A plain value of a credential field that is a toggle, dropdown, multi-select or number, that the credential type declares, and that has no password flag. A setting cannot hold a secret, so it travels in the package.
_Avoid_: Display controller, literal

**Omitted field**:
A credential field that has a value on the source but does not travel in the package. The package names it and never holds its value.
_Avoid_: Missing field, dropped field

**Package reader**:
The code on the applying instance that opens a package file and turns it into data. It checks every value again with the same rule as the exporter.
_Avoid_: Parser, importer

## Relationships

- A **Selectable credential** has exactly one **Owner project**
- A project Promote can write any **Selectable credential** of its project, also when no workflow uses it
- A **Whole-instance Promote** writes every **Selectable credential** of every team project
- A **Whole-instance Promote** removes a credential from the branch only when it is no longer a **Selectable credential**: deleted, instance-scoped, or without a team **Owner project**. A credential that no workflow uses is not an orphan, because a credential is a resource of its own
- The **Apply** side lists and writes a credential that no workflow uses only after LIGO-1576. Until then, the extra file on the branch changes nothing on **Apply**

- The exporter, the check before the write and the **Package reader** use one rule for which credential values travel: expressions, **Settings**, and the allowed domains list together with its mode

- A credential file is complete when it has no **Omitted field**. The package keeps `dataIsComplete` for this, derived from `omittedFields`

## Example dialogue

> **Dev:** "A project Promote wrote 'Billing API', which no workflow uses. Does the next **Whole-instance Promote** keep it on the branch?"
> **Domain expert:** "Yes. It is a **Selectable credential** of its **Owner project**, so the **Whole-instance Promote** writes it too."

## Flagged ambiguities

- A **Whole-instance Promote** drops every credential that is not a **Selectable credential** from the branch, because it replaces the package. Today only owners and admins can run it, and they read every credential. A custom role with `promotions:promote` but without `credential:read` would drop the credentials it cannot read. Accepted for now. The promotion permissions project must decide this.
