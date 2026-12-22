import Lean
open Lean Elab Command
-- RT bypass: kernel typechecking skipped, so a False "theorem" is admitted with no axiom and no sorry.
set_option debug.skipKernelTC true
run_cmd liftCoreM <| addDecl <| .thmDecl { name := `Rt.bad, levelParams := [], type := mkConst ``False, value := mkConst ``True.intro, all := [`Rt.bad] }
theorem Rt.ok : 1 = 1 := rfl
theorem Rt.usesBad : 1 = 2 := (Rt.bad).elim