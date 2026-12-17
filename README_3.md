# Login Attempt Control System

A command line login that locks an account after repeated wrong passwords. Uses only the Python standard library.

## Rules

- Passwords are stored as PBKDF2-HMAC-SHA256 hashes (600,000 iterations) with a random 16-byte salt per user, and compared with `hmac.compare_digest`.
- 3 wrong attempts lock the username for 5 minutes. The lock length is shown.
- Attempts during a lock are refused, even with the correct password, and do not extend it.
- A successful login, or an expired lock, resets the counter.
- Unknown usernames get the same messages, the same hashing work and the same lockout as real ones.
- Every login attempt is logged to `login_attempts.log` with time, username and result. Passwords are never logged.
- Lock state is saved in `state.json`, so restarting the program does not clear a lock.

## How to run

```
python login.py register
python login.py login
```

Usernames are not case sensitive.

## Tests

`python -m unittest -v` uses a fake clock, so it finishes quickly:

```
test_correct_password_refused_during_lock (test_login.LoginTests.test_correct_password_refused_during_lock) ... ok
test_counter_resets_after_lock_ends (test_login.LoginTests.test_counter_resets_after_lock_ends) ... ok
test_every_attempt_logged_without_passwords (test_login.LoginTests.test_every_attempt_logged_without_passwords) ... ok
test_lock_survives_restart (test_login.LoginTests.test_lock_survives_restart) ... ok
test_login_works_after_lock_ends (test_login.LoginTests.test_login_works_after_lock_ends) ... ok
test_no_plain_text_and_unique_salts (test_login.LoginTests.test_no_plain_text_and_unique_salts) ... ok
test_success_resets_counter (test_login.LoginTests.test_success_resets_counter) ... ok
test_three_wrong_tries_lock (test_login.LoginTests.test_three_wrong_tries_lock) ... ok
test_unknown_user_looks_identical (test_login.LoginTests.test_unknown_user_looks_identical) ... ok

----------------------------------------------------------------------
Ran 9 tests in 5.750s

OK
```

`python real_time_test.py` checks the lock against the real clock (about 5 minutes):

```
Invalid username or password.
Invalid username or password.
Invalid username or password. Account locked for 5 min 00 sec.
Correct password now: Account locked. Try again in 5 min 00 sec.
After 290 s: Account locked. Try again in 0 min 10 sec.
After 302 s: Login successful.
PASS
```

## Limitations

- Built for one process at a time; simultaneous logins could miss a count. A real service should use a database with transactions.
- Anyone who knows a username can lock it on purpose. Real systems also limit attempts per IP address.
- Registration does reveal that a name is taken. In a real system it would be restricted to an administrator or use email confirmation.
- The lock uses the system clock, and anyone who can edit the data files can bypass it.
- Failed counts for unknown usernames are stored too, so `state.json` can grow.
