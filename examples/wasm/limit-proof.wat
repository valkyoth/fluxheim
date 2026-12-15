(module
  ;; Test fixture: the same export needs 2 MiB and more than 1,000 fuel.
  (memory 32)
  (func (export "fluxheim_access_decision") (result i32) (local $n i32)
    i32.const 1000 local.set $n
    (loop $count
      local.get $n i32.const 1 i32.sub local.tee $n br_if $count)
    i32.const 1))
