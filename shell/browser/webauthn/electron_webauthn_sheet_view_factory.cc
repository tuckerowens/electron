// Copyright (c) 2026 Amazon.com, Inc.
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

// Stands in for Chrome's
// chrome/browser/ui/views/webauthn/sheet_view_factory.cc, which builds the
// sheets of every WebAuthn flow, including the Google Password Manager, hybrid
// and passkey sheets that Electron does not compile. Only the steps of the
// security key PIN flow are built here.

#include "chrome/browser/ui/views/webauthn/sheet_view_factory.h"

#include <memory>

#include "chrome/browser/ui/views/webauthn/authenticator_client_pin_entry_sheet_view.h"
#include "chrome/browser/ui/views/webauthn/authenticator_request_sheet_view.h"
#include "chrome/browser/ui/webauthn/sheet_models.h"
#include "chrome/browser/webauthn/authenticator_request_dialog_model.h"

namespace {

// Like the placeholder in Chrome's sheet_view_factory.cc, for steps this
// factory does not build.
class PlaceholderSheetModel : public AuthenticatorSheetModelBase {
 public:
  using AuthenticatorSheetModelBase::AuthenticatorSheetModelBase;

 private:
  // AuthenticatorSheetModelBase:
  std::u16string GetStepTitle() const override { return std::u16string(); }
  std::u16string GetStepDescription() const override {
    return std::u16string();
  }
};

}  // namespace

// Copies the matching cases of Chrome's CreateSheetViewForCurrentStepOf().
std::unique_ptr<AuthenticatorRequestSheetView> CreateSheetViewForCurrentStepOf(
    AuthenticatorRequestDialogModel* dialog_model) {
  using Step = AuthenticatorRequestDialogModel::Step;
  using PinMode = AuthenticatorClientPinEntrySheetModel::Mode;

  switch (dialog_model->step()) {
    case Step::kClientPinChange:
      return std::make_unique<AuthenticatorClientPinEntrySheetView>(
          std::make_unique<AuthenticatorClientPinEntrySheetModel>(
              dialog_model, PinMode::kPinChange, dialog_model->pin_error));
    case Step::kClientPinEntry:
      return std::make_unique<AuthenticatorClientPinEntrySheetView>(
          std::make_unique<AuthenticatorClientPinEntrySheetModel>(
              dialog_model, PinMode::kPinEntry, dialog_model->pin_error));
    case Step::kClientPinSetup:
      return std::make_unique<AuthenticatorClientPinEntrySheetView>(
          std::make_unique<AuthenticatorClientPinEntrySheetModel>(
              dialog_model, PinMode::kPinSetup, dialog_model->pin_error));
    case Step::kUsbInsertAndActivate:
      return std::make_unique<AuthenticatorRequestSheetView>(
          std::make_unique<AuthenticatorInsertAndActivateUsbSheetModel>(
              dialog_model));
    case Step::kTimedOut:
      return std::make_unique<AuthenticatorRequestSheetView>(
          std::make_unique<AuthenticatorTimeoutErrorModel>(dialog_model));
    case Step::kKeyNotRegistered:
      return std::make_unique<AuthenticatorRequestSheetView>(
          std::make_unique<AuthenticatorNotRegisteredErrorModel>(dialog_model));
    case Step::kKeyAlreadyRegistered:
      return std::make_unique<AuthenticatorRequestSheetView>(
          std::make_unique<AuthenticatorAlreadyRegisteredErrorModel>(
              dialog_model));
    case Step::kMissingCapability:
      return std::make_unique<AuthenticatorRequestSheetView>(
          AuthenticatorGenericErrorSheetModel::ForMissingCapability(
              dialog_model));
    case Step::kStorageFull:
      return std::make_unique<AuthenticatorRequestSheetView>(
          AuthenticatorGenericErrorSheetModel::ForStorageFull(dialog_model));
    case Step::kClientPinErrorSoftBlock:
      return std::make_unique<AuthenticatorRequestSheetView>(
          AuthenticatorGenericErrorSheetModel::ForClientPinErrorSoftBlock(
              dialog_model));
    case Step::kClientPinErrorHardBlock:
      return std::make_unique<AuthenticatorRequestSheetView>(
          AuthenticatorGenericErrorSheetModel::ForClientPinErrorHardBlock(
              dialog_model));
    case Step::kClientPinErrorAuthenticatorRemoved:
      return std::make_unique<AuthenticatorRequestSheetView>(
          AuthenticatorGenericErrorSheetModel::
              ForClientPinErrorAuthenticatorRemoved(dialog_model));
    case Step::kClientPinTapAgain:
      return std::make_unique<AuthenticatorRequestSheetView>(
          std::make_unique<AuthenticatorClientPinTapAgainSheetModel>(
              dialog_model));
    default:
      return std::make_unique<AuthenticatorRequestSheetView>(
          std::make_unique<PlaceholderSheetModel>(dialog_model));
  }
}
