# Stage 15: fix what real code showed

Asked by the user on 2026-12-10 after the real-repository run: fix every problem
in the list, with hand-written encryption detection **last**. Numbers are the
ones used when the list was given. Results go in `answers/`.

Rules that still hold: names resolve as whole names; unconfirmed facts stay
`verify`; no policy date without the primary document; the corpus ground truth
is not edited; scanned code is never run. A fix made after reading a benchmark's
failures means that benchmark is no longer an independent measure: say so.

## Order

- [x] A. Names and rules: C# MLDsa/SlhDsa (4), IDEA (5), unknown hybrid, PQ and
      cipher names (9), key size kept from names such as aes-256-gcm (12)
- [x] B. Values: PBE iteration counts (6), Java non-final locals (7), Python
      name assigned twice to one value (8)
- [x] C. Files not read: shell scripts and Dockerfiles (10), Ansible lists (11)
- [x] D. Noise and fields: padding, hash, key size, flags (13), config false
      positives (14), import-only unknowns (15), DER files that are not keys (16)
- [x] E. Values passed through parameters, fields and other classes (1)
- [x] F. Misuse checks: constant keys, passwords, IVs, salts, seeds, disabled
      certificate and hostname checks (2)
- [ ] G. Policy profiles from primary documents (17), confirm `verify` facts
      (18), the MLKem.Generate rule (19), release and dependency checks (20)
      -- 17, 18, 19 done; 20 NOT done (see answers/policy-and-facts.md)
- [ ] H. Hand-written encryption (3). Last.
      -- detector built and measured; tests, fuzzing and schema docs NOT done
