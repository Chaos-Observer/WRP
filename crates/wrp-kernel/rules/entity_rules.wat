;; 确定性规则模块：实体状态机（Spawn / Move / Damage）
;;
;; ABI
;;   step(state_ptr, state_cap, state_len, input_ptr, input_len) -> i32
;;   返回 >=0：新状态字节长度；<0：错误码
;;
;; 状态布局（原地修改，小端）
;;   +0            : u32 count
;;   +4 + i*32     : { i64 id, i64 x, i64 y, i64 hp }
;;
;; 输入布局
;;   +0            : u32 count
;;   +4 + i*33     : { u8 tag, i64 a, i64 b, i64 c, i64 d }
;;     tag=1 Spawn : a=id, b=x, c=y, d=hp
;;     tag=2 Move  : a=id, b=dx, c=dy
;;     tag=3 Damage: a=id, b=amount
;;
;; 错误码
;;   -1 格式错误  -2 未知实体  -3 算术溢出  -4 实体已存在  -5 容量不足  -6 非法 tag
;;   -7 燃料不足
;;
;; 燃料不足由规则自己判定（调用宿主 `fuel_left`），不依赖运行时的 trap：
;; trap 在部分平台上无法安全传播，而规则内返回错误码是确定且可复现的。
;; 阈值 400 是执行一次「返回 + 后续指令」的保守下界。
;;
;; 该模块不含任何时钟、随机数、浮点或状态性宿主调用，因此执行轨迹只由输入决定。

(module
  (import "env" "fuel_left" (func $fuel_left (result i64)))
  (memory (export "memory") 64)

  (func (export "step")
    (param $sp i32) (param $scap i32) (param $slen i32) (param $ip i32) (param $ilen i32)
    (result i32)
    (local $count i32)
    (local $n i32)
    (local $i i32)
    (local $p i32)
    (local $tag i32)
    (local $id i64)
    (local $b i64)
    (local $c i64)
    (local $d i64)
    (local $j i32)
    (local $found i32)
    (local $ep i32)
    (local $src i32)
    (local $sum i64)

    ;; ---- 头部校验 ----
    (if (i32.lt_u (local.get $slen) (i32.const 4)) (then (return (i32.const -1))))
    (if (i32.lt_u (local.get $ilen) (i32.const 4)) (then (return (i32.const -1))))
    (if (i32.gt_u (local.get $slen) (local.get $scap)) (then (return (i32.const -1))))

    (local.set $count (i32.load (local.get $sp)))
    (local.set $n (i32.load (local.get $ip)))

    ;; slen 必须等于 4 + count*32
    (if (i32.ne (local.get $slen)
                (i32.add (i32.const 4) (i32.shl (local.get $count) (i32.const 5))))
      (then (return (i32.const -1))))
    ;; ilen 必须等于 4 + n*33
    (if (i32.ne (local.get $ilen)
                (i32.add (i32.const 4) (i32.mul (local.get $n) (i32.const 33))))
      (then (return (i32.const -1))))

    (local.set $i (i32.const 0))
    (block $done
      (loop $each
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))

        ;; 燃料自检：不足则确定性返回 -7，绝不触发运行时 trap。
        (if (i64.lt_s (call $fuel_left) (i64.const 400))
          (then (return (i32.const -7))))

        (local.set $p (i32.add (local.get $ip)
                               (i32.add (i32.const 4) (i32.mul (local.get $i) (i32.const 33)))))
        (local.set $tag (i32.load8_u (local.get $p)))
        (local.set $id (i64.load offset=1 (local.get $p)))
        (local.set $b (i64.load offset=9 (local.get $p)))
        (local.set $c (i64.load offset=17 (local.get $p)))
        (local.set $d (i64.load offset=25 (local.get $p)))

        ;; ---- 线性查找 id ----
        (local.set $found (i32.const -1))
        (local.set $j (i32.const 0))
        (block $found_done
          (loop $scan
            (br_if $found_done (i32.ge_u (local.get $j) (local.get $count)))
            (local.set $ep (i32.add (local.get $sp)
                                    (i32.add (i32.const 4) (i32.shl (local.get $j) (i32.const 5)))))
            (if (i64.eq (i64.load (local.get $ep)) (local.get $id))
              (then
                (local.set $found (local.get $j))
                (br $found_done)))
            (local.set $j (i32.add (local.get $j) (i32.const 1)))
            (br $scan)
          )
        )

        (if (i32.eq (local.get $tag) (i32.const 1))
          (then
            ;; ---- Spawn ----
            (if (i32.ge_s (local.get $found) (i32.const 0))
              (then (return (i32.const -4))))
            (if (i32.gt_u (i32.add (local.get $slen) (i32.const 32)) (local.get $scap))
              (then (return (i32.const -5))))
            (local.set $ep (i32.add (local.get $sp) (local.get $slen)))
            (i64.store (local.get $ep) (local.get $id))
            (i64.store offset=8 (local.get $ep) (local.get $b))
            (i64.store offset=16 (local.get $ep) (local.get $c))
            (i64.store offset=24 (local.get $ep) (local.get $d))
            (local.set $slen (i32.add (local.get $slen) (i32.const 32)))
            (local.set $count (i32.add (local.get $count) (i32.const 1)))
            (i32.store (local.get $sp) (local.get $count))
          )
          (else
            (if (i32.eq (local.get $tag) (i32.const 2))
              (then
                ;; ---- Move ----
                (if (i32.lt_s (local.get $found) (i32.const 0))
                  (then (return (i32.const -2))))
                (local.set $ep (i32.add (local.get $sp)
                                        (i32.add (i32.const 4)
                                                 (i32.shl (local.get $found) (i32.const 5)))))
                ;; x += b（带符号溢出检测）
                (local.set $sum (i64.add (i64.load offset=8 (local.get $ep)) (local.get $b)))
                (if (i64.lt_s
                      (i64.and
                        (i64.xor (i64.load offset=8 (local.get $ep)) (local.get $sum))
                        (i64.xor (local.get $b) (local.get $sum)))
                      (i64.const 0))
                  (then (return (i32.const -3))))
                (i64.store offset=8 (local.get $ep) (local.get $sum))
                ;; y += c
                (local.set $sum (i64.add (i64.load offset=16 (local.get $ep)) (local.get $c)))
                (if (i64.lt_s
                      (i64.and
                        (i64.xor (i64.load offset=16 (local.get $ep)) (local.get $sum))
                        (i64.xor (local.get $c) (local.get $sum)))
                      (i64.const 0))
                  (then (return (i32.const -3))))
                (i64.store offset=16 (local.get $ep) (local.get $sum))
              )
              (else
                (if (i32.eq (local.get $tag) (i32.const 3))
                  (then
                    ;; ---- Damage ----
                    (if (i32.lt_s (local.get $found) (i32.const 0))
                      (then (return (i32.const -2))))
                    (local.set $ep (i32.add (local.get $sp)
                                            (i32.add (i32.const 4)
                                                     (i32.shl (local.get $found) (i32.const 5)))))
                    (local.set $sum (i64.add (i64.load offset=24 (local.get $ep)) (local.get $b)))
                    (if (i64.lt_s
                          (i64.and
                            (i64.xor (i64.load offset=24 (local.get $ep)) (local.get $sum))
                            (i64.xor (local.get $b) (local.get $sum)))
                          (i64.const 0))
                      (then (return (i32.const -3))))
                    (i64.store offset=24 (local.get $ep) (local.get $sum))
                  )
                  (else
                    (if (i32.eq (local.get $tag) (i32.const 4))
                      (then
                        ;; ---- Despawn ----
                        (if (i32.lt_s (local.get $found) (i32.const 0))
                          (then (return (i32.const -2))))
                        (local.set $count (i32.sub (local.get $count) (i32.const 1)))
                        ;; 用尾部实体填补空洞，保持数组紧凑
                        (if (i32.ne (local.get $found) (local.get $count))
                          (then
                            (local.set $ep
                              (i32.add (local.get $sp)
                                       (i32.add (i32.const 4)
                                                (i32.shl (local.get $found) (i32.const 5)))))
                            (local.set $src
                              (i32.add (local.get $sp)
                                       (i32.add (i32.const 4)
                                                (i32.shl (local.get $count) (i32.const 5)))))
                            (i64.store (local.get $ep) (i64.load (local.get $src)))
                            (i64.store offset=8 (local.get $ep) (i64.load offset=8 (local.get $src)))
                            (i64.store offset=16 (local.get $ep) (i64.load offset=16 (local.get $src)))
                            (i64.store offset=24 (local.get $ep) (i64.load offset=24 (local.get $src)))))
                        (i32.store (local.get $sp) (local.get $count))
                        (local.set $slen (i32.sub (local.get $slen) (i32.const 32)))
                      )
                      (else (return (i32.const -6)))
                    )
                  )
                )
              )
            )
          )
        )

        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $each)
      )
    )

    (local.get $slen)
  )
)
