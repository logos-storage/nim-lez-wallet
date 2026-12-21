# Same memory manager and checks as logos-storage-nim, which imports this package.
switch("mm", "refc")
switch("threads", "on")
switch("styleCheck", "usages")
switch("styleCheck", "error")
# begin Nimble config (version 2)
when withDir(thisDir(), system.fileExists("nimble.paths")):
  include "nimble.paths"
# end Nimble config
