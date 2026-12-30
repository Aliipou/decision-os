-- NON-GATING probe: prints the shapes Aeneas extracted, for the proof author. A failing `#print`
-- here is not a verification failure (the workflow step is continue-on-error).
import DosAudit.Funs
open Aeneas Aeneas.Std Result
#print dos_audit.chain.Line
#print dos_audit.chain.Digest
#print dos_audit.chain.hashed
#print dos_audit.chain.link
#print dos_audit.chain.anchor_check
#print dos_audit.chain.finish
#print dos_audit.chain.step
#print dos_audit.chain.check_chain
#print dos_audit.chain.check_chain_loop
#print dos_audit.chain.check_chain_loop.body
