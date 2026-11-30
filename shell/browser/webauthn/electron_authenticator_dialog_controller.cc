// Copyright (c) 2026 Amazon.com, Inc.
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

#include "shell/browser/webauthn/electron_authenticator_dialog_controller.h"

#include <sstream>
#include <utility>

#include "base/check.h"
#include "base/functional/callback.h"
#include "base/no_destructor.h"
#include "chrome/browser/ui/views/webauthn/authenticator_request_sheet_view.h"
#include "chrome/browser/ui/views/webauthn/sheet_view_factory.h"
#include "chrome/browser/ui/webauthn/authenticator_request_sheet_model.h"
#include "chrome/browser/ui/webauthn/sheet_models.h"
#include "components/web_modal/web_contents_modal_dialog_manager.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/web_contents.h"

namespace electron {

namespace {

using Step = AuthenticatorRequestDialogModel::Step;

#if DCHECK_IS_ON()
using SheetForTesting = ElectronAuthenticatorDialogController::SheetForTesting;

ElectronAuthenticatorDialogController* g_active_controller = nullptr;
std::vector<std::string>& StepHistory() {
  static base::NoDestructor<std::vector<std::string>> history;
  return *history;
}
std::vector<SheetForTesting>& SheetHistory() {
  static base::NoDestructor<std::vector<SheetForTesting>> history;
  return *history;
}

SheetForTesting ReadSheet(AuthenticatorRequestDialogModel* model) {
  auto view = CreateSheetViewForCurrentStepOf(model);
  AuthenticatorRequestSheetModel* sheet = view->model();
  SheetForTesting result;
  std::ostringstream step;
  step << model->step();
  result.step = step.str();
  result.title = sheet->GetStepTitle();
  result.description = sheet->GetStepDescription();
  for (auto& text : sheet->GetAdditionalDescriptions()) {
    if (!text.empty()) {
      result.additional_descriptions.push_back(std::move(text));
    }
  }
  result.error = sheet->GetError();
  if (sheet->IsOtherMechanismButtonVisible()) {
    result.other_mechanism_button_label = sheet->GetOtherMechanismButtonLabel();
  }
  if (sheet->GetAcceptButtonState() !=
      AuthenticatorRequestSheetModel::AcceptButtonState::kNotVisible) {
    result.accept_button_label = sheet->GetAcceptButtonLabel();
  }
  if (sheet->IsCancelButtonVisible()) {
    result.cancel_button_label = sheet->GetCancelButtonLabel();
  }
  return result;
}
#endif

}  // namespace

ElectronAuthenticatorDialogController::ElectronAuthenticatorDialogController(
    scoped_refptr<AuthenticatorRequestDialogModel> model,
    content::GlobalRenderFrameHostId render_frame_host_id,
    base::RepeatingClosure cancel_callback,
    base::RepeatingClosure start_over_callback)
    : model_(std::move(model)),
      render_frame_host_id_(render_frame_host_id),
      cancel_callback_(std::move(cancel_callback)),
      start_over_callback_(std::move(start_over_callback)) {
  model_->AddObserver(this);
#if DCHECK_IS_ON()
  g_active_controller = this;
  StepHistory().clear();
  SheetHistory().clear();
#endif
}

ElectronAuthenticatorDialogController::
    ~ElectronAuthenticatorDialogController() {
  model_->RemoveObserver(this);
#if DCHECK_IS_ON()
  if (g_active_controller == this) {
    g_active_controller = nullptr;
  }
#endif
}

void ElectronAuthenticatorDialogController::SetRelyingPartyId(
    const std::string& relying_party_id) {
  model_->relying_party_id = relying_party_id;
}

// Mirrors ChromeAuthenticatorRequestDelegate::
// UpdateModelForTransportAvailability(), without the fields for Bluetooth,
// hybrid, incognito and platform biometrics, which no Electron sheet reads.
void ElectronAuthenticatorDialogController::UpdateModelForTransportAvailability(
    const TransportAvailabilityInfo& tai) {
  model_->request_type = tai.request_type;
  model_->resident_key_requirement = tai.resident_key_requirement;
  model_->attestation_conveyance_preference =
      tai.attestation_conveyance_preference;
}

// Mirrors the security key part of AuthenticatorRequestDialogController::
// StartFlow() and
// StartGuidedFlowForMostLikelyTransportOrShowMechanismSelection(), with the
// StartGuidedFlowForTransport() USB case. Chrome also builds a list of
// mechanisms (passkeys, phones, platform authenticators) and may ask the user
// to pick one; Electron's dialog only knows security keys. Chrome goes
// straight to the USB step only when USB is the only mechanism. With a
// platform authenticator (Touch ID, platform passkeys) available, Chrome would
// show its mechanism list or the platform prompt, so the system prompt is the
// UI here, until a security key is plugged in: from then on the USB step shows
// so that a key that cannot serve the request gets an error sheet instead of
// ending the request without one. Chrome's delegate calls StartFlow() once,
// while the step is still kNotStarted; this one is also called when a
// restarted request is enumerated, and then only shows the USB step again.
void ElectronAuthenticatorDialogController::StartFlow(
    const TransportAvailabilityInfo& tai,
    bool has_platform_authenticator,
    bool has_usb_key) {
  const bool has_usb =
      tai.available_transports.Has(
          device::FidoTransportProtocol::kUsbHumanInterfaceDevice) &&
      (!has_platform_authenticator || has_usb_key);
  if (started_) {
    if (model_->step() == Step::kNotStarted && has_usb) {
      SetCurrentStep(Step::kUsbInsertAndActivate);
    }
    return;
  }

  started_ = true;
  if (pending_step_) {
    SetCurrentStep(*pending_step_);
    pending_step_.reset();
  } else if (has_usb) {
    SetCurrentStep(Step::kUsbInsertAndActivate);
  }
}

void ElectronAuthenticatorDialogController::OnUsbKeyAdded() {
  if (started_ && model_->step() == Step::kNotStarted) {
    SetCurrentStep(Step::kUsbInsertAndActivate);
  }
}

// Mirrors AuthenticatorRequestDialogController::SetCurrentStep(), without the
// hybrid timer.
void ElectronAuthenticatorDialogController::SetCurrentStep(Step step) {
  if (!started_) {
    // Dialog isn't showing yet. Remember to show this step when it appears.
    pending_step_ = step;
    return;
  }
  model_->SetStep(step);
}

// Mirrors AuthenticatorRequestDialogController::CollectPIN().
void ElectronAuthenticatorDialogController::CollectPIN(
    CollectPINOptions options,
    base::OnceCallback<void(std::u16string)> provide_pin_cb) {
  pin_callback_ = std::move(provide_pin_cb);
  model_->min_pin_length = options.min_pin_length;
  model_->pin_error = options.error;
  switch (options.reason) {
    case device::pin::PINEntryReason::kChallenge:
      model_->pin_attempts = options.attempts;
      SetCurrentStep(Step::kClientPinEntry);
      return;
    case device::pin::PINEntryReason::kChange:
      SetCurrentStep(Step::kClientPinChange);
      return;
    case device::pin::PINEntryReason::kSet:
      SetCurrentStep(Step::kClientPinSetup);
      return;
  }
}

// Mirrors AuthenticatorRequestDialogController::FinishCollectToken().
void ElectronAuthenticatorDialogController::FinishCollectToken() {
  SetCurrentStep(Step::kClientPinTapAgain);
}

// Mirrors AuthenticatorRequestDialogController::OnRequestTimeout().
void ElectronAuthenticatorDialogController::OnRequestTimeout() {
  // The request may time out while the UI shows a different error.
  if (!is_request_complete()) {
    SetCurrentStep(Step::kTimedOut);
  }
}

// Mirrors AuthenticatorRequestDialogController::OnActivatedKeyNotRegistered().
void ElectronAuthenticatorDialogController::OnActivatedKeyNotRegistered() {
  CHECK(!is_request_complete(), base::NotFatalUntil::M163);
  SetCurrentStep(Step::kKeyNotRegistered);
}

// Mirrors
// AuthenticatorRequestDialogController::OnActivatedKeyAlreadyRegistered().
void ElectronAuthenticatorDialogController::OnActivatedKeyAlreadyRegistered() {
  CHECK(!is_request_complete(), base::NotFatalUntil::M163);
  SetCurrentStep(Step::kKeyAlreadyRegistered);
}

// Mirrors AuthenticatorRequestDialogController::OnSoftPINBlock().
void ElectronAuthenticatorDialogController::OnSoftPINBlock() {
  SetCurrentStep(Step::kClientPinErrorSoftBlock);
}

// Mirrors AuthenticatorRequestDialogController::OnHardPINBlock().
void ElectronAuthenticatorDialogController::OnHardPINBlock() {
  SetCurrentStep(Step::kClientPinErrorHardBlock);
}

// Mirrors AuthenticatorRequestDialogController::
// OnAuthenticatorRemovedDuringPINEntry().
void ElectronAuthenticatorDialogController::
    OnAuthenticatorRemovedDuringPINEntry() {
  SetCurrentStep(Step::kClientPinErrorAuthenticatorRemoved);
}

// Mirrors AuthenticatorRequestDialogController::
// OnAuthenticatorMissingResidentKeys().
void ElectronAuthenticatorDialogController::
    OnAuthenticatorMissingResidentKeys() {
  SetCurrentStep(Step::kMissingCapability);
}

// Mirrors AuthenticatorRequestDialogController::
// OnAuthenticatorMissingUserVerification().
void ElectronAuthenticatorDialogController::
    OnAuthenticatorMissingUserVerification() {
  SetCurrentStep(Step::kMissingCapability);
}

// Mirrors AuthenticatorRequestDialogController::
// OnAuthenticatorMissingLargeBlob().
void ElectronAuthenticatorDialogController::OnAuthenticatorMissingLargeBlob() {
  SetCurrentStep(Step::kMissingCapability);
}

// Mirrors AuthenticatorRequestDialogController::OnNoCommonAlgorithms().
void ElectronAuthenticatorDialogController::OnNoCommonAlgorithms() {
  SetCurrentStep(Step::kMissingCapability);
}

// Mirrors AuthenticatorRequestDialogController::OnAuthenticatorStorageFull().
void ElectronAuthenticatorDialogController::OnAuthenticatorStorageFull() {
  SetCurrentStep(Step::kStorageFull);
}

// Mirrors AuthenticatorRequestDialogController::is_request_complete().
bool ElectronAuthenticatorDialogController::is_request_complete() const {
  return model_->step() == Step::kTimedOut ||
         model_->step() == Step::kKeyNotRegistered ||
         model_->step() == Step::kKeyAlreadyRegistered ||
         model_->step() == Step::kMissingCapability ||
         model_->step() == Step::kErrorWindowsHelloNotEnabled ||
         model_->step() == Step::kClosed;
}

// Mirrors AuthenticatorRequestDialogController::OnRequestComplete(), without
// the autofill branch.
void ElectronAuthenticatorDialogController::OnRequestComplete() {
  SetCurrentStep(Step::kClosed);
}

// Mirrors AuthenticatorRequestDialogController::CancelAuthenticatorRequest(),
// without the restart of passive (conditional and ambient) requests, which
// never use this dialog.
void ElectronAuthenticatorDialogController::CancelAuthenticatorRequest() {
  if (is_request_complete()) {
    SetCurrentStep(Step::kClosed);
  }
  cancel_callback_.Run();
}

// Mirrors AuthenticatorRequestDialogController::OnHavePIN().
void ElectronAuthenticatorDialogController::OnHavePIN(std::u16string pin) {
  if (!pin_callback_) {
    // Protect against the view submitting a PIN more than once without
    // receiving a matching response first. CollectPIN() is called again if
    // the user needs to be prompted for a retry.
    return;
  }
  std::move(pin_callback_).Run(pin);
}

// Mirrors AuthenticatorRequestDialogController::StartOver(), without the
// Google Password Manager prefs and ResetEphemeralState(), whose state
// (credentials, priority mechanism, saved authenticators) no Electron sheet
// uses. Chrome then shows kMechanismSelection, which Electron has no sheet
// for, so this hides the dialog until the restarted request shows its next
// step.
void ElectronAuthenticatorDialogController::StartOver() {
  if (!content::RenderFrameHost::FromID(render_frame_host_id_)) {
    return;
  }
  // The restarted request asks for the PIN again; a PIN typed into the old
  // sheet would go to the old request's callback, which nothing waits on.
  pin_callback_.Reset();
  // Like ChromeAuthenticatorRequestDelegate::OnStartOver(), so that observers
  // of the restarted request stop reacting to events of the old one.
  model_->generation++;
  start_over_callback_.Run();
  SetCurrentStep(Step::kNotStarted);
}

void ElectronAuthenticatorDialogController::OnStepTransition() {
#if DCHECK_IS_ON()
  std::ostringstream name;
  name << model_->step();
  StepHistory().push_back(name.str());
  if (!model_->should_dialog_be_closed()) {
    SheetHistory().push_back(ReadSheet(model_.get()));
  }
#endif
}

#if DCHECK_IS_ON()
// static
std::optional<ElectronAuthenticatorDialogController::StateForTesting>
ElectronAuthenticatorDialogController::GetStateForTesting() {
  if (!g_active_controller) {
    return std::nullopt;
  }
  auto* model = g_active_controller->model_.get();
  if (model->should_dialog_be_closed()) {
    return std::nullopt;
  }
  auto* rfh = content::RenderFrameHost::FromID(
      g_active_controller->render_frame_host_id_);
  auto* web_contents =
      rfh ? content::WebContents::FromRenderFrameHost(rfh) : nullptr;
  auto* manager =
      web_contents ? web_modal::WebContentsModalDialogManager::FromWebContents(
                         web_contents)
                   : nullptr;
  return StateForTesting{ReadSheet(model),
                         manager && manager->IsDialogActive()};
}

// static
std::vector<std::string>
ElectronAuthenticatorDialogController::GetStepHistoryForTesting() {
  return StepHistory();
}

// static
std::vector<SheetForTesting>
ElectronAuthenticatorDialogController::GetSheetHistoryForTesting() {
  return SheetHistory();
}

ElectronAuthenticatorDialogController::SheetForTesting::SheetForTesting() =
    default;
ElectronAuthenticatorDialogController::SheetForTesting::SheetForTesting(
    const SheetForTesting&) = default;
ElectronAuthenticatorDialogController::SheetForTesting::~SheetForTesting() =
    default;

// static
void ElectronAuthenticatorDialogController::SubmitPinForTesting(
    std::u16string pin) {
  if (!g_active_controller) {
    return;
  }
  auto* model = g_active_controller->model_.get();
  if (model->step() != Step::kClientPinEntry) {
    return;
  }
  // Does what AuthenticatorClientPinEntrySheetView does on typing and on
  // pressing "Next".
  auto sheet = CreateSheetViewForCurrentStepOf(model);
  static_cast<AuthenticatorClientPinEntrySheetModel*>(sheet->model())
      ->SetPinCode(std::move(pin));
  sheet->model()->OnAccept();
}

// static
bool ElectronAuthenticatorDialogController::IsRequestStartedForTesting() {
  return g_active_controller && g_active_controller->started_ &&
         g_active_controller->model_->step() != Step::kClosed;
}

// static
std::string ElectronAuthenticatorDialogController::GetPendingStepForTesting() {
  if (!g_active_controller || !g_active_controller->pending_step_) {
    return std::string();
  }
  std::ostringstream name;
  name << *g_active_controller->pending_step_;
  return name.str();
}

// static
void ElectronAuthenticatorDialogController::PressBackForTesting() {
  if (!g_active_controller) {
    return;
  }
  // Does what pressing the sheet's other-mechanism button ("Save another way"
  // or "Use a different passkey") does.
  CreateSheetViewForCurrentStepOf(g_active_controller->model_.get())
      ->model()
      ->OnBack();
}

// static
void ElectronAuthenticatorDialogController::AcceptForTesting() {
  if (!g_active_controller) {
    return;
  }
  auto view =
      CreateSheetViewForCurrentStepOf(g_active_controller->model_.get());
  if (view->model()->GetAcceptButtonState() ==
      AuthenticatorRequestSheetModel::AcceptButtonState::kEnabled) {
    view->model()->OnAccept();
  }
}

// static
void ElectronAuthenticatorDialogController::CancelForTesting() {
  if (!g_active_controller) {
    return;
  }
  // Does what pressing "Cancel" does.
  CreateSheetViewForCurrentStepOf(g_active_controller->model_.get())
      ->model()
      ->OnCancel();
}
#endif

}  // namespace electron
