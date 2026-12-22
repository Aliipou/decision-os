-- Informative only (refine-fdk.yml "Probe"): prints the generated definitions the proofs unfold.
import V.DosConsent.Funs
import V.DosCore.Funs
open Aeneas Aeneas.Std
#print dos_consent.legit.RecClass
#print dos_consent.legit.Records
#print dos_consent.legit.Persons
#print dos_consent.legit.has_valid
#print dos_consent.legit.any_inalienable
#print dos_consent.legit.first_missing
#print dos_consent.legit.gate_core
#print dos_consent.legit.class_of
#print dos_consent.legit.outcome_refusal
#print dos_core.verdict.Verdict.rank
#print dos_core.verdict.meet
#check @dos_consent.legit.has_valid.eq_1
#check @dos_consent.legit.gate_core.eq_1
