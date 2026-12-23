------------------------ MODULE MC_SpentStoreDurable ------------------------
\* Standalone TLC model of SpentStoreDurable: two processes, one token, times 0..3.
EXTENDS SpentStoreDurable
MCProcs == {"p1", "p2"}
MCTokens == {1}
MCTimes == 0..3
MCExp == [t \in MCTokens |-> 2]
=============================================================================