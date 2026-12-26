import json
from app import unlock

OLD, NEW = unlock.fernet_of("old key"), unlock.fernet_of("new key")


def tok(f, s="secret"):
    return f.encrypt(s.encode()).decode()


def test_old_token_is_opened_and_written_with_the_new_key():
    text, done, left = unlock.reencrypt(tok(OLD), OLD, NEW)
    assert (done, left) == (1, 0) and NEW.decrypt(text.encode()) == b"secret"


def test_prefix_and_json_around_the_token_stay():
    text, done, _ = unlock.reencrypt("enc1:" + tok(OLD), OLD, NEW)
    assert text.startswith("enc1:") and done == 1 and NEW.decrypt(text[5:].encode()) == b"secret"
    j, done, _ = unlock.reencrypt(json.dumps({"url": "https://x", "auth": tok(OLD)}), OLD, NEW)
    assert done == 1 and json.loads(j)["url"] == "https://x" and NEW.decrypt(json.loads(j)["auth"].encode()) == b"secret"


def test_what_the_new_key_reads_is_left_alone():
    t = tok(NEW)
    assert unlock.reencrypt(t, OLD, NEW) == (t, 0, 0)


def test_a_wrong_key_changes_nothing():
    t = tok(unlock.fernet_of("third key"))
    assert unlock.reencrypt(t, OLD, NEW) == (t, 0, 1)


def test_long_text_is_one_token():
    text, done, left = unlock.reencrypt(tok(OLD, "x" * 200000), OLD, NEW)
    assert (done, left) == (1, 0) and len(NEW.decrypt(text.encode())) == 200000
