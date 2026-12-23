-- Prints the generated definitions of the authority extraction (informative; CI only).
import V.DosAuthority.Funs
open Aeneas Aeneas.Std
#print dos_authority.attn.Rights
#print dos_authority.attn.Bytes
#print dos_authority.attn.Body
#print dos_authority.attn.Lives
#print dos_authority.attn.bytes_eq
#print dos_authority.attn.is_prefix
#print dos_authority.attn.covers
#print dos_authority.attn.scope_covers
#print dos_authority.attn.scope_within
#print dos_authority.attn.implies
#print dos_authority.attn.rights_subset
#print dos_authority.attn.attenuation
#print dos_authority.attn.link_binding
#print dos_authority.attn.any_expired
#print dos_authority.attn.any_stale
#check @UScalar.eq_equiv
#check @WP.spec_ok
