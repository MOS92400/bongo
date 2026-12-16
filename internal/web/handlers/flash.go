package handlers

import (
	"net/http"
	"strings"

	"github.com/bongo-project/bongo/internal/i18n"
	"github.com/bongo-project/bongo/internal/web/middleware"
)

// Flash banners are allow-listed keys, never request text. A redirect carries
// one or more wire keys (flash=user-created); a page renders only keys found
// in flashMessages, translated for the viewer. Unknown keys, free text, an
// i18n message ID or more than maxFlashKeys values render no banner, so a link
// someone else crafted cannot put its own words on a Bongo page.
//
// flashKey values are declared in this file only (the handler tests scan for
// any other writer of flash=). A message in flashMessages must contain no
// format verbs: nothing is ever interpolated into a flash.

// maxFlashKeys caps the keys one redirect may carry (a result plus notes).
const maxFlashKeys = 3

// flashKey is the wire form of one allow-listed flash message.
type flashKey struct{ id string }

// withFlash appends the flash keys to a path, composing with any parameters
// already on it (withInviteWarning, for one).
func withFlash(path string, keys ...flashKey) string {
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, "flash="+k.id)
	}
	return appendParams(path, strings.Join(parts, "&"))
}

// carryFlash copies the request's allow-listed flash keys onto a redirect, for a
// page that redirects before anything renders. Anything else is dropped.
func carryFlash(path string, r *http.Request) string {
	vals := r.URL.Query()["flash"]
	if len(vals) > maxFlashKeys {
		return path
	}
	var keys []flashKey
	for _, v := range vals {
		if _, ok := flashMessages[v]; ok {
			keys = append(keys, flashKey{v})
		}
	}
	if len(keys) == 0 {
		return path
	}
	return withFlash(path, keys...)
}

// flashErrorIDs are the keys whose banner is a failure, not a success. A page
// that shows flashes picks its banner level with flashLevel.
var flashErrorIDs = map[string]bool{
	flashSecurityInvalidPassword.id:   true,
	flashSecurityInvalidAuthCode.id:   true,
	flashSecurityRevokeIncomplete.id:  true,
	flashRequireAppPasswordsNone.id:   true,
	flashRequireAppPasswordsNo2FA.id:  true,
	flashRequireAppPasswordsFailed.id: true,
	flashClientCertInvalid.id:         true,
	flashClientCertDuplicate.id:       true,
	flashClientCertLimit.id:           true,
	flashClientCertNotFound.id:        true,
}

// flashLevel is "error" when any of the request's flash keys is a failure,
// "warning" when the action worked but left the user something to do, and
// "success" otherwise.
func flashLevel(r *http.Request) string {
	level := "success"
	for _, v := range r.URL.Query()["flash"] {
		if flashErrorIDs[v] {
			return "error"
		}
		if v == flashSecurityAppPasswordsReadd.id || v == flashSecurityClientCertsCleared.id {
			level = "warning"
		}
	}
	return level
}

// flashText returns the translated banner for the request's flash keys, or ""
// when there are none, too many, or any is not in the allow-list. Several keys
// read as sentences: a part not ending in punctuation gets a full stop.
func flashText(r *http.Request) string {
	vals := r.URL.Query()["flash"]
	if len(vals) == 0 || len(vals) > maxFlashKeys {
		return ""
	}
	locale := middleware.LocaleFromContext(r.Context())
	var b strings.Builder
	for i, v := range vals {
		msgID, ok := flashMessages[v]
		if !ok {
			return ""
		}
		text := i18n.T(locale, msgID)
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(text)
		if i < len(vals)-1 && !strings.HasSuffix(text, ".") && !strings.HasSuffix(text, "!") && !strings.HasSuffix(text, "?") {
			b.WriteByte('.')
		}
	}
	return b.String()
}

var (
	flashSent                        = flashKey{"sent"}
	flashSentLocalQueued             = flashKey{"sent-local-queued"}
	flashQueued                      = flashKey{"queued"}
	flashDraftSaved                  = flashKey{"draft-saved"}
	flashRuleCreated                 = flashKey{"rule-created"}
	flashRuleUpdated                 = flashKey{"rule-updated"}
	flashVacationSaved               = flashKey{"vacation-saved"}
	flashFetchCreated                = flashKey{"fetch-created"}
	flashFetchSaved                  = flashKey{"fetch-saved"}
	flashFetchDeleted                = flashKey{"fetch-deleted"}
	flashExportStarted               = flashKey{"export-started"}
	flashFetchResumed                = flashKey{"fetch-resumed"}
	flashSendAsRequested             = flashKey{"send-as-requested"}
	flashFwdCodeSent                 = flashKey{"forward-code-sent"}
	flashFwdVerified                 = flashKey{"forward-verified"}
	flashFwdSavedPending             = flashKey{"forward-saved-pending"}
	flashSettingsSavedNote           = flashKey{"settings-saved-note"}
	flashFwdRuleVerify               = flashKey{"forward-rule-verify"}
	flashFwdRateLimited              = flashKey{"forward-rate-limited"}
	flashFwdUnavailable              = flashKey{"forward-unavailable"}
	flashFwdTooManyPending           = flashKey{"forward-too-many-pending"}
	flashArchived                    = flashKey{"archived"}
	flashUnarchived                  = flashKey{"unarchived"}
	flashQuotaExceeded               = flashKey{"quota-exceeded"}
	flashSettingsSaved               = flashKey{"settings-saved"}
	flashAddressAlreadyVerified      = flashKey{"address-already-verified"}
	flashVerificationCodeSent        = flashKey{"verification-code-sent"}
	flashAddressVerified             = flashKey{"address-verified"}
	flashResourceCreated             = flashKey{"resource-created"}
	flashSharedCreated               = flashKey{"shared-created"}
	flashSharedMemberAdded           = flashKey{"shared-member-added"}
	flashSharedMemberRemoved         = flashKey{"shared-member-removed"}
	flashBookingCancelled            = flashKey{"booking-cancelled"}
	flashUserCreated                 = flashKey{"user-created"}
	flashUserUpdated                 = flashKey{"user-updated"}
	flashUserEnabled                 = flashKey{"user-enabled"}
	flashUserDisabled                = flashKey{"user-disabled"}
	flashCannotDeleteSelf            = flashKey{"cannot-delete-self"}
	flashUserFeaturesSaved           = flashKey{"user-features-saved"}
	flashCannotDisableLastAdminWeb   = flashKey{"cannot-disable-last-admin-web"}
	flashCannotDeleteLastAdmin       = flashKey{"cannot-delete-last-admin"}
	flashUserDeleted                 = flashKey{"user-deleted"}
	flashUserDeletedWithErrors       = flashKey{"user-deleted-with-errors"}
	flashDomainAddedMX               = flashKey{"domain-added-mx"}
	flashDomainAddedNoMX             = flashKey{"domain-added-no-mx"}
	flashDomainToggled               = flashKey{"domain-toggled"}
	flashDomainHasAliases            = flashKey{"domain-has-aliases"}
	flashDomainHasDependents         = flashKey{"domain-has-dependents"}
	flashDomainDeleted               = flashKey{"domain-deleted"}
	flashDKIMGenerated               = flashKey{"dkim-generated"}
	flashCatchAllSet                 = flashKey{"catchall-set"}
	flashCatchAllCleared             = flashKey{"catchall-cleared"}
	flashDomainOwnerSet              = flashKey{"owner-set"}
	flashDomainAdminGranted          = flashKey{"admin-granted"}
	flashDomainAdminRevoked          = flashKey{"admin-revoked"}
	flashDomainQuotaSet              = flashKey{"quota-set"}
	flashAliasCreated                = flashKey{"alias-created"}
	flashAliasDeleted                = flashKey{"alias-deleted"}
	flashGroupCreated                = flashKey{"group-created"}
	flashGroupUpdated                = flashKey{"group-updated"}
	flashGroupDeleted                = flashKey{"group-deleted"}
	flashFolderShared                = flashKey{"folder-shared"}
	flashFolderUnshared              = flashKey{"folder-unshared"}
	flashFolderCreated               = flashKey{"folder-created"}
	flashFolderRenamed               = flashKey{"folder-renamed"}
	flashFolderDeleted               = flashKey{"folder-deleted"}
	flashBookShared                  = flashKey{"book-shared"}
	flashBookUnshared                = flashKey{"book-unshared"}
	flashQueueFlushed                = flashKey{"queue-flushed"}
	flashPolicy2FAUpdated            = flashKey{"policy-2fa-updated"}
	flashAddressAdded                = flashKey{"address-added"}
	flashCannotRemovePrimary         = flashKey{"cannot-remove-primary"}
	flashAddressRemoved              = flashKey{"address-removed"}
	flashSendGranted                 = flashKey{"send-granted"}
	flashEventCreated                = flashKey{"event-created"}
	flashEventUpdated                = flashKey{"event-updated"}
	flashEventDeleted                = flashKey{"event-deleted"}
	flashNoFileUploaded              = flashKey{"no-file-uploaded"}
	flashEventsImported              = flashKey{"events-imported"}
	flashEventsImportedSomeFailed    = flashKey{"events-imported-some-failed"}
	flashContactsImported            = flashKey{"contacts-imported"}
	flashContactsImportedSomeSkipped = flashKey{"contacts-imported-some-skipped"}
	flashTrashEmptied                = flashKey{"trash-emptied"}
	flashMessageMoved                = flashKey{"message-moved"}
	flashMessageTrashed              = flashKey{"message-trashed"}
	flashMessageDeleted              = flashKey{"message-deleted"}
	flashMarkedSpam                  = flashKey{"marked-spam"}
	flashMarkedNotSpam               = flashKey{"marked-not-spam"}
	flashTrainingSkipped             = flashKey{"training-skipped"}
	flashContactCreated              = flashKey{"contact-created"}
	flashContactUpdated              = flashKey{"contact-updated"}
	flashContactDeleted              = flashKey{"contact-deleted"}
	flashAlreadyInContacts           = flashKey{"already-in-contacts"}
	flashContactAdded                = flashKey{"contact-added"}
	flashAddressBookCreated          = flashKey{"addressbook-created"}
	flashAddressBookRenamed          = flashKey{"addressbook-renamed"}
	flashAddressBookDeleted          = flashKey{"addressbook-deleted"}
	flashContactGroupCreated         = flashKey{"contact-group-created"}
	flashContactGroupRenamed         = flashKey{"contact-group-renamed"}
	flashContactGroupDeleted         = flashKey{"contact-group-deleted"}
	flashContactGroupMemberAdded     = flashKey{"contact-group-member-added"}
	flashContactGroupMemberRemoved   = flashKey{"contact-group-member-removed"}
	flashContactSelfSet              = flashKey{"contact-self-set"}
	flashContactSelfCleared          = flashKey{"contact-self-cleared"}
	flashFileReadFailed              = flashKey{"file-read-failed"}
	flashQuarantineReleased          = flashKey{"quarantine-message-released"}
	flashQuarantineDeleted           = flashKey{"quarantine-message-deleted"}
	flashQuarantineNoneSelected      = flashKey{"quarantine-none-selected"}
	flashQuarantineBulkReleased      = flashKey{"quarantine-released"}
	flashQuarantineBulkDeleted       = flashKey{"quarantine-deleted"}
	flashQuarantineBulkRescanned     = flashKey{"quarantine-rescanned"}
	flashQuarantineBulkProcessed     = flashKey{"quarantine-processed"}
	flashQuarantineSomeFailed        = flashKey{"quarantine-some-failed"}
	flashSecuritySetupExpired        = flashKey{"security-setup-expired"}
	flashSecurityInvalidCode         = flashKey{"security-invalid-code"}
	flashSecurityPasswordRequired    = flashKey{"security-password-required"}
	flashSecurity2FADisabled         = flashKey{"security-2fa-disabled"}
	flashSecurityFieldsRequired      = flashKey{"security-fields-required"}
	flashSecurityPasswordsMismatch   = flashKey{"security-passwords-mismatch"}
	flashSecurityPasswordShort       = flashKey{"security-password-short"}
	flashSecurityPasswordLong        = flashKey{"security-password-long"}
	flashSecurityPasswordSame        = flashKey{"security-password-same"}
	flashSecurityPasswordChanged     = flashKey{"security-password-changed"}
	flashSecurity2FAAlreadyEnabled   = flashKey{"security-2fa-already-enabled"}
	flashSecurityInvalidPassword     = flashKey{"security-invalid-password"}
	flashSecurityInvalidAuthCode     = flashKey{"security-invalid-auth-code"}
	flashClientCertAdded             = flashKey{"client-cert-added"}
	flashClientCertRemoved           = flashKey{"client-cert-removed"}
	flashClientCertInvalid           = flashKey{"client-cert-invalid"}
	flashClientCertDuplicate         = flashKey{"client-cert-duplicate"}
	flashClientCertLimit             = flashKey{"client-cert-limit"}
	flashClientCertNotFound          = flashKey{"client-cert-not-found"}
	flashSecurityClientCertsCleared  = flashKey{"security-client-certs-cleared"}
	flashTwoFactorResetClientCerts   = flashKey{"two-factor-reset-client-certs"}
	flashRuleDeleted                 = flashKey{"rule-deleted"}
	flashAppPasswordRevoked          = flashKey{"app-password-revoked"}
	flashAppPasswordsRevokedAll      = flashKey{"app-passwords-revoked-all"}
	flashTwoFactorReset              = flashKey{"two-factor-reset"}

	// Password change with an app password revoke that did not finish, and the
	// per-account switch (all on the Security page).
	flashSecurityRevokeIncomplete     = flashKey{"security-app-passwords-revoke-incomplete"}
	flashSecurityAppPasswordsReadd    = flashKey{"security-app-passwords-readd"}
	flashRequireAppPasswordsOn        = flashKey{"require-app-passwords-on"}
	flashRequireAppPasswordsOff       = flashKey{"require-app-passwords-off"}
	flashRequireAppPasswordsNone      = flashKey{"require-app-passwords-none"}
	flashRequireAppPasswordsNo2FA     = flashKey{"require-app-passwords-no-2fa"}
	flashRequireAppPasswordsFailed    = flashKey{"require-app-passwords-failed"}
	flashSecurity2FADisabledMailAgain = flashKey{"security-2fa-disabled-mail-again"}
)

var flashMessages = map[string]string{
	flashFetchCreated.id:                "fetch.flashCreated",
	flashFetchSaved.id:                  "fetch.flashSaved",
	flashFetchDeleted.id:                "fetch.flashDeleted",
	flashExportStarted.id:               "export.flashStarted",
	flashFetchResumed.id:                "fetch.flashResumed",
	flashSent.id:                        "compose.flashSent",
	flashSentLocalQueued.id:             "compose.flashSentLocalQueued",
	flashQueued.id:                      "compose.flashQueued",
	flashDraftSaved.id:                  "compose.flashDraftSaved",
	flashRuleCreated.id:                 "rules.flashCreated",
	flashRuleUpdated.id:                 "rules.flashUpdated",
	flashVacationSaved.id:               "settings.vacationSaved",
	flashSendAsRequested.id:             "settings.sendAsRequested",
	flashFwdCodeSent.id:                 "settings.fwdCodeSent",
	flashFwdVerified.id:                 "settings.fwdVerified",
	flashFwdSavedPending.id:             "settings.fwdSavedPending",
	flashSettingsSavedNote.id:           "settings.fwdSavedPrefix",
	flashFwdRuleVerify.id:               "settings.fwdRuleVerify",
	flashFwdRateLimited.id:              "settings.fwdRateLimited",
	flashFwdUnavailable.id:              "settings.fwdUnavailable",
	flashFwdTooManyPending.id:           "settings.fwdTooManyPending",
	flashArchived.id:                    "mail.archived",
	flashUnarchived.id:                  "mail.unarchived",
	flashQuotaExceeded.id:               "quota.exceeded",
	flashSettingsSaved.id:               "flash.settingsSaved",
	flashAddressAlreadyVerified.id:      "flash.addressAlreadyVerified",
	flashVerificationCodeSent.id:        "flash.verificationCodeSent",
	flashAddressVerified.id:             "flash.addressVerified",
	flashResourceCreated.id:             "flash.resourceCreated",
	flashSharedCreated.id:               "flash.sharedCreated",
	flashSharedMemberAdded.id:           "flash.sharedMemberAdded",
	flashSharedMemberRemoved.id:         "flash.sharedMemberRemoved",
	flashBookingCancelled.id:            "flash.bookingCancelled",
	flashUserCreated.id:                 "flash.userCreated",
	flashUserUpdated.id:                 "flash.userUpdated",
	flashUserEnabled.id:                 "flash.userEnabled",
	flashUserDisabled.id:                "flash.userDisabled",
	flashCannotDeleteSelf.id:            "flash.cannotDeleteSelf",
	flashUserFeaturesSaved.id:           "flash.userFeaturesSaved",
	flashCannotDisableLastAdminWeb.id:   "flash.cannotDisableLastAdminWeb",
	flashCannotDeleteLastAdmin.id:       "flash.cannotDeleteLastAdmin",
	flashUserDeleted.id:                 "flash.userDeleted",
	flashUserDeletedWithErrors.id:       "flash.userDeletedWithErrors",
	flashDomainAddedMX.id:               "flash.domainAddedMx",
	flashDomainAddedNoMX.id:             "flash.domainAddedNoMx",
	flashDomainToggled.id:               "flash.domainToggled",
	flashDomainHasAliases.id:            "flash.domainHasAliases",
	flashDomainHasDependents.id:         "flash.domainHasDependents",
	flashDomainDeleted.id:               "flash.domainDeleted",
	flashDKIMGenerated.id:               "flash.dkimGenerated",
	flashCatchAllSet.id:                 "flash.catchallSet",
	flashCatchAllCleared.id:             "flash.catchallCleared",
	flashDomainOwnerSet.id:              "flash.ownerSet",
	flashDomainAdminGranted.id:          "flash.adminGranted",
	flashDomainAdminRevoked.id:          "flash.adminRevoked",
	flashDomainQuotaSet.id:              "flash.quotaSet",
	flashAliasCreated.id:                "flash.aliasCreated",
	flashAliasDeleted.id:                "flash.aliasDeleted",
	flashGroupCreated.id:                "flash.groupCreated",
	flashGroupUpdated.id:                "flash.groupUpdated",
	flashGroupDeleted.id:                "flash.groupDeleted",
	flashFolderShared.id:                "flash.folderShared",
	flashFolderUnshared.id:              "flash.folderUnshared",
	flashFolderCreated.id:               "flash.folderCreated",
	flashFolderRenamed.id:               "flash.folderRenamed",
	flashFolderDeleted.id:               "flash.folderDeleted",
	flashBookShared.id:                  "flash.bookShared",
	flashBookUnshared.id:                "flash.bookUnshared",
	flashQueueFlushed.id:                "flash.queueFlushed",
	flashPolicy2FAUpdated.id:            "flash.policy2faUpdated",
	flashAddressAdded.id:                "flash.addressAdded",
	flashCannotRemovePrimary.id:         "flash.cannotRemovePrimary",
	flashAddressRemoved.id:              "flash.addressRemoved",
	flashSendGranted.id:                 "flash.sendGranted",
	flashEventCreated.id:                "flash.eventCreated",
	flashEventUpdated.id:                "flash.eventUpdated",
	flashEventDeleted.id:                "flash.eventDeleted",
	flashNoFileUploaded.id:              "flash.noFileUploaded",
	flashEventsImported.id:              "flash.eventsImported",
	flashEventsImportedSomeFailed.id:    "flash.eventsImportedSomeFailed",
	flashContactsImported.id:            "flash.contactsImported",
	flashContactsImportedSomeSkipped.id: "flash.contactsImportedSomeSkipped",
	flashTrashEmptied.id:                "flash.trashEmptied",
	flashMessageMoved.id:                "flash.messageMoved",
	flashMessageTrashed.id:              "flash.messageTrashed",
	flashMessageDeleted.id:              "flash.messageDeleted",
	flashMarkedSpam.id:                  "flash.markedSpam",
	flashMarkedNotSpam.id:               "flash.markedNotSpam",
	flashTrainingSkipped.id:             "flash.trainingSkipped",
	flashContactCreated.id:              "flash.contactCreated",
	flashContactUpdated.id:              "flash.contactUpdated",
	flashContactDeleted.id:              "flash.contactDeleted",
	flashAlreadyInContacts.id:           "flash.alreadyInContacts",
	flashContactAdded.id:                "flash.contactAdded",
	flashAddressBookCreated.id:          "flash.addressBookCreated",
	flashAddressBookRenamed.id:          "flash.addressBookRenamed",
	flashAddressBookDeleted.id:          "flash.addressBookDeleted",
	flashContactGroupCreated.id:         "flash.contactGroupCreated",
	flashContactGroupRenamed.id:         "flash.contactGroupRenamed",
	flashContactGroupDeleted.id:         "flash.contactGroupDeleted",
	flashContactGroupMemberAdded.id:     "flash.contactGroupMemberAdded",
	flashContactGroupMemberRemoved.id:   "flash.contactGroupMemberRemoved",
	flashContactSelfSet.id:              "flash.contactSelfSet",
	flashContactSelfCleared.id:          "flash.contactSelfCleared",
	flashFileReadFailed.id:              "flash.fileReadFailed",
	flashQuarantineReleased.id:          "flash.quarantineMessageReleased",
	flashQuarantineDeleted.id:           "flash.quarantineMessageDeleted",
	flashQuarantineNoneSelected.id:      "flash.quarantineNoneSelected",
	flashQuarantineBulkReleased.id:      "flash.quarantineReleased",
	flashQuarantineBulkDeleted.id:       "flash.quarantineDeleted",
	flashQuarantineBulkRescanned.id:     "flash.quarantineRescanned",
	flashQuarantineBulkProcessed.id:     "flash.quarantineProcessed",
	flashQuarantineSomeFailed.id:        "flash.quarantineSomeFailed",
	flashSecuritySetupExpired.id:        "flash.securitySetupExpired",
	flashSecurityInvalidCode.id:         "flash.securityInvalidCode",
	flashSecurityPasswordRequired.id:    "flash.securityPasswordRequired",
	flashSecurity2FADisabled.id:         "flash.security2faDisabled",
	flashSecurityFieldsRequired.id:      "flash.securityFieldsRequired",
	flashSecurityPasswordsMismatch.id:   "flash.securityPasswordsMismatch",
	flashSecurityPasswordShort.id:       "flash.securityPasswordShort",
	flashSecurityPasswordLong.id:        "flash.securityPasswordLong",
	flashSecurityPasswordSame.id:        "flash.securityPasswordSame",
	flashSecurityPasswordChanged.id:     "flash.securityPasswordChanged",
	flashSecurity2FAAlreadyEnabled.id:   "flash.security2faAlreadyEnabled",
	flashSecurityInvalidPassword.id:     "flash.securityInvalidPassword",
	flashSecurityInvalidAuthCode.id:     "flash.securityInvalidAuthCode",
	flashClientCertAdded.id:             "flash.clientCertAdded",
	flashClientCertRemoved.id:           "flash.clientCertRemoved",
	flashClientCertInvalid.id:           "flash.clientCertInvalid",
	flashClientCertDuplicate.id:         "flash.clientCertDuplicate",
	flashClientCertLimit.id:             "flash.clientCertLimit",
	flashClientCertNotFound.id:          "flash.clientCertNotFound",
	flashSecurityClientCertsCleared.id:  "flash.securityClientCertsCleared",
	flashTwoFactorResetClientCerts.id:   "flash.twoFactorResetClientCerts",
	flashRuleDeleted.id:                 "flash.ruleDeleted",
	flashAppPasswordRevoked.id:          "flash.appPasswordRevoked",
	flashAppPasswordsRevokedAll.id:      "flash.appPasswordsRevokedAll",
	flashTwoFactorReset.id:              "flash.twoFactorReset",

	flashSecurityRevokeIncomplete.id:     "flash.securityRevokeIncomplete",
	flashSecurityAppPasswordsReadd.id:    "flash.securityAppPasswordsReadd",
	flashRequireAppPasswordsOn.id:        "flash.requireAppPasswordsOn",
	flashRequireAppPasswordsOff.id:       "flash.requireAppPasswordsOff",
	flashRequireAppPasswordsNone.id:      "flash.requireAppPasswordsNone",
	flashRequireAppPasswordsNo2FA.id:     "flash.requireAppPasswordsNo2fa",
	flashRequireAppPasswordsFailed.id:    "flash.requireAppPasswordsFailed",
	flashSecurity2FADisabledMailAgain.id: "flash.security2faDisabledMailAgain",
}
