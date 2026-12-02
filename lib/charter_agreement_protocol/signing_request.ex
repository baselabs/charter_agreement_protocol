defmodule CharterAgreementProtocol.SigningRequest do
  @moduledoc """
  Exact bytes and key coordinates for one external signing operation.
  CAP never authorizes, signs, or handles private keys.
  """

  @enforce_keys [:purpose, :kind, :protocol_revision, :kid, :alg, :transcript]
  defstruct @enforce_keys

  @type purpose ::
          :descriptor_continuity
          | :descriptor_possession
          | :acceptance
          | :party_replacement
          | :termination
          | :receipt

  @type t :: %__MODULE__{
          purpose: purpose(),
          kind: :party_descriptor | :acceptance | :termination | :receipt,
          protocol_revision: pos_integer(),
          kid: binary(),
          alg: binary(),
          transcript: binary()
        }
end
