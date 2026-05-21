#include "storage/postgres_fdw_secret_storage.hpp"
#include "storage/postgres_catalog.hpp"
#include "storage/postgres_transaction.hpp"
#include "postgres_utils.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/printer.hpp"

#include <atomic>

namespace duckdb {

string SecretStorageFdw::default_name = "duckdb_secrets_fdw";
string SecretStorageFdw::server_prefix = "duckdb_secret_";

SecretStorageFdw::SecretStorageFdw(string name_p, bool specified_explicitly_p, bool create_if_missing_p)
    : name(specified_explicitly_p ? std::move(name_p) : default_name),
      specified_explicitly(specified_explicitly_p), create_if_missing(create_if_missing_p) {
}

bool SecretStorageFdw::DisabledByUser() const {
	return specified_explicitly && name.empty();
}

// Escape a value for embedding inside a single-quoted SQL literal.
static string EscapeLiteral(const string &input) {
	string out;
	out.reserve(input.size());
	for (char c : input) {
		if (c == '\'') {
			out += "''";
		} else {
			out += c;
		}
	}
	return out;
}

bool SecretStorageFdw::Exists(PostgresConnection &connection) {
	if (name.empty()) {
		return false;
	}
	string query =
	    StringUtil::Format("SELECT 1 FROM pg_foreign_data_wrapper WHERE fdwname = '%s'", EscapeLiteral(name));
	string err_msg;
	auto res = connection.TryQuery(nullptr, query, &err_msg);
	if (!err_msg.empty() || !res) {
		return false;
	}
	return res->Count() > 0;
}

string SecretStorageFdw::Create(PostgresConnection &connection) {
	// Handler-less wrapper: usable as metadata-only container for SERVER + USER MAPPING.
	auto quoted_name = PostgresUtils::QuotePostgresIdentifier(name);
	string err_msg;
	connection.TryQuery(nullptr, StringUtil::Format("CREATE FOREIGN DATA WRAPPER %s", quoted_name), &err_msg);
	if (!err_msg.empty()) {
		return err_msg;
	}
	// Self-document the wrapper's purpose -- otherwise a handler-less FDW looks like junk.
	connection.TryQuery(nullptr,
	                    StringUtil::Format("COMMENT ON FOREIGN DATA WRAPPER %s IS "
	                                       "'Handler-less wrapper used by the DuckDB postgres extension to store "
	                                       "DuckDB secrets as SERVER + USER MAPPING rows. Not used for queries.'",
	                                       quoted_name),
	                    &err_msg);
	// COMMENT failure isn't fatal; the wrapper is functional without it.
	return string();
}

std::atomic<int64_t> PostgresFdwSecretStorage::next_tie_break_offset(100);

int64_t PostgresFdwSecretStorage::GetNextTieBreakOffset() {
	return next_tie_break_offset.fetch_add(1, std::memory_order_acq_rel);
}

PostgresFdwSecretStorage::PostgresFdwSecretStorage(const string &storage_name_p, string attached_database_name_p,
                                                   string fdw_name_p)
    : SecretStorage(storage_name_p, GetNextTieBreakOffset()),
      attached_database_name(std::move(attached_database_name_p)), fdw_name(std::move(fdw_name_p)) {
	persistent = true;
}

PostgresFdwSecretStorage::~PostgresFdwSecretStorage() {
}

optional_ptr<PostgresCatalog> PostgresFdwSecretStorage::GetPostgresCatalog(ClientContext &context) {
	auto &db_manager = DatabaseManager::Get(context);
	auto attached_db = db_manager.GetDatabase(context, attached_database_name);
	if (!attached_db) {
		return nullptr;
	}
	auto &catalog = attached_db->GetCatalog();
	if (catalog.GetCatalogType() != "postgres") {
		return nullptr;
	}
	return &catalog.Cast<PostgresCatalog>();
}

// Read path: pull (srvname, srvtype, um_visible, src, opt) rows. One option per row.
// DISTINCT ON picks the best mapping per server (CURRENT_USER over PUBLIC).
vector<PostgresFdwSecretStorage::FdwSecretRow>
PostgresFdwSecretStorage::FetchRows(PostgresTransaction &transaction, optional_ptr<const string> name_filter,
                                    optional_ptr<const string> type_filter) {
	string srvname_predicate;
	if (name_filter) {
		srvname_predicate = StringUtil::Format(" AND fs.srvname = '%s'",
		                                       EscapeLiteral(SecretStorageFdw::server_prefix + *name_filter));
	}
	string srvtype_predicate;
	if (type_filter) {
		srvtype_predicate = StringUtil::Format(" AND fs.srvtype = '%s'", EscapeLiteral(*type_filter));
	}

	string query = StringUtil::Format(
	    R"(WITH chosen AS (
  SELECT DISTINCT ON (fs.srvname)
      fs.oid AS srvid, fs.srvname, fs.srvtype, fs.srvoptions, um.umoptions,
      (um.umoptions IS NOT NULL) AS um_visible
  FROM pg_foreign_server fs
  JOIN pg_foreign_data_wrapper fdw ON fdw.oid = fs.srvfdw
  LEFT JOIN pg_user_mappings um
      ON um.srvid = fs.oid AND um.usename IN (CURRENT_USER, 'public')
  WHERE fdw.fdwname = '%s'
    AND fs.srvname LIKE '%s%%'
    AND fs.srvtype IS NOT NULL%s%s
  ORDER BY fs.srvname,
           CASE WHEN um.usename = CURRENT_USER THEN 0 ELSE 1 END
)
SELECT srvname, srvtype, um_visible, 'srv'::text AS src, opt
FROM chosen, LATERAL unnest(srvoptions) AS opt
UNION ALL
SELECT srvname, srvtype, um_visible, 'um'::text AS src, opt
FROM chosen
JOIN LATERAL unnest(coalesce(umoptions, ARRAY[]::text[])) AS opt ON true
ORDER BY 1, 4)",
	    EscapeLiteral(fdw_name), EscapeLiteral(SecretStorageFdw::server_prefix), srvname_predicate,
	    srvtype_predicate);

	auto result = transaction.Query(query);
	vector<FdwSecretRow> rows;
	idx_t i = 0;
	idx_t count = result->Count();
	while (i < count) {
		string srvname = result->GetString(i, 0);
		FdwSecretRow row;
		row.secret_name = srvname.substr(SecretStorageFdw::server_prefix.size());
		row.secret_type = result->GetString(i, 1);
		row.um_visible = result->GetBool(i, 2);

		while (i < count && result->GetString(i, 0) == srvname) {
			string src = result->GetString(i, 3);
			string opt = result->GetString(i, 4);
			auto eq = opt.find('=');
			if (eq != string::npos) {
				FdwOption o;
				o.key = StringUtil::Lower(opt.substr(0, eq));
				o.value = opt.substr(eq + 1);
				o.from_user_mapping = (src == "um");
				row.options.push_back(std::move(o));
			}
			i++;
		}
		rows.push_back(std::move(row));
	}
	return rows;
}

// Construct a KeyValueSecret directly from catalog options. We don't run options through the
// type's CreateSecretFunction because SecretManager::CreateSecret would re-register the secret
// and recurse back into StoreSecret on this storage. The trade-off is that `redact_keys` is not
// repopulated on read; redaction policy is enforced on the write path (StoreSecret partitions
// options) and via the convention that the USER MAPPING is the only place sensitive options
// belong. We still flag the obvious violation -- a key whose name suggests sensitivity on the
// SERVER side -- via a simple heuristic against well-known redact keys.
unique_ptr<SecretEntry> PostgresFdwSecretStorage::BuildSecretEntry(ClientContext &context, const FdwSecretRow &row) {
	if (row.secret_type.empty()) {
		Printer::PrintF("WARN: skipping foreign server '%s%s': missing TYPE\n", SecretStorageFdw::server_prefix,
		                row.secret_name);
		return nullptr;
	}

	// Best-effort check: a small set of well-known sensitive option names; if any appears on the
	// SERVER side, the row is malformed.
	static const char *const known_sensitive_keys[] = {"secret",
	                                                   "secret_access_key",
	                                                   "password",
	                                                   "session_token",
	                                                   "token",
	                                                   "client_secret",
	                                                   "private_key",
	                                                   "sas_token",
	                                                   "connection_string",
	                                                   "account_key"};
	for (auto &opt : row.options) {
		if (opt.from_user_mapping) {
			continue;
		}
		for (auto *known : known_sensitive_keys) {
			if (opt.key == known) {
				Printer::PrintF("WARN: skipping foreign server '%s%s': sensitive option '%s' is on SERVER, "
				                "must be on USER MAPPING\n",
				                SecretStorageFdw::server_prefix, row.secret_name, opt.key);
				return nullptr;
			}
		}
	}

	(void)context;
	vector<string> scope;
	auto secret = make_uniq<KeyValueSecret>(scope, row.secret_type, "config", row.secret_name);
	for (auto &opt : row.options) {
		secret->secret_map[opt.key] = Value(opt.value);
	}

	auto entry = make_uniq<SecretEntry>(unique_ptr<const BaseSecret>(std::move(secret)));
	entry->storage_mode = storage_name;
	entry->persist_type = SecretPersistType::PERSISTENT;
	return entry;
}

vector<SecretEntry> PostgresFdwSecretStorage::AllSecrets(optional_ptr<CatalogTransaction> transaction) {
	vector<SecretEntry> result;
	auto &context = transaction->GetContext();
	auto catalog_ptr = GetPostgresCatalog(context);
	if (!catalog_ptr) {
		return result;
	}
	auto &pg_tx = PostgresTransaction::Get(context, *catalog_ptr);
	auto rows = FetchRows(pg_tx, nullptr, nullptr);
	for (auto &row : rows) {
		auto entry = BuildSecretEntry(context, row);
		if (entry) {
			result.push_back(*entry);
		}
	}
	return result;
}

SecretMatch PostgresFdwSecretStorage::LookupSecret(const string &path, const string &type,
                                                   optional_ptr<CatalogTransaction> transaction) {
	SecretMatch best;
	auto &context = transaction->GetContext();
	auto catalog_ptr = GetPostgresCatalog(context);
	if (!catalog_ptr) {
		return best;
	}
	auto &pg_tx = PostgresTransaction::Get(context, *catalog_ptr);
	string type_lower = StringUtil::Lower(type);
	auto rows = FetchRows(pg_tx, nullptr, &type_lower);
	for (auto &row : rows) {
		auto entry = BuildSecretEntry(context, row);
		if (entry) {
			best = SelectBestMatch(*entry, path, tie_break_offset, best);
		}
	}
	return best;
}

unique_ptr<SecretEntry> PostgresFdwSecretStorage::GetSecretByName(const string &name,
                                                                  optional_ptr<CatalogTransaction> transaction) {
	auto &context = transaction->GetContext();
	auto catalog_ptr = GetPostgresCatalog(context);
	if (!catalog_ptr) {
		return nullptr;
	}
	auto &pg_tx = PostgresTransaction::Get(context, *catalog_ptr);
	auto rows = FetchRows(pg_tx, &name, nullptr);
	if (rows.empty()) {
		return nullptr;
	}
	return BuildSecretEntry(context, rows.front());
}

// Returns true only when a SERVER by this name exists AND lives under our configured FDW.
// A same-named SERVER under a different FDW reports as not-existing here, so we never
// touch it via DROP/REPLACE. CREATE will still fail at the Postgres unique-name constraint
// in that case, surfacing a clear error from the server.
bool PostgresFdwSecretStorage::ServerExists(PostgresTransaction &transaction, const string &server_name) {
	string query = StringUtil::Format(
	    "SELECT 1 FROM pg_foreign_server fs "
	    "JOIN pg_foreign_data_wrapper fdw ON fdw.oid = fs.srvfdw "
	    "WHERE fs.srvname = '%s' AND fdw.fdwname = '%s'",
	    EscapeLiteral(server_name), EscapeLiteral(fdw_name));
	auto res = transaction.Query(query);
	return res->Count() > 0;
}

static string FormatOptions(const vector<std::pair<string, string>> &options) {
	string out;
	for (idx_t i = 0; i < options.size(); i++) {
		if (i > 0) {
			out += ", ";
		}
		// Option keys in Postgres FDW OPTIONS must be unquoted identifiers; values are quoted strings.
		out += PostgresUtils::QuotePostgresIdentifier(options[i].first);
		out += " '";
		out += EscapeLiteral(options[i].second);
		out += "'";
	}
	return out;
}

void PostgresFdwSecretStorage::EmitCreateServer(PostgresTransaction &transaction, const string &server_name,
                                                const string &type,
                                                const vector<std::pair<string, string>> &options) {
	string query = StringUtil::Format("CREATE SERVER %s TYPE '%s' FOREIGN DATA WRAPPER %s",
	                                  PostgresUtils::QuotePostgresIdentifier(server_name), EscapeLiteral(type),
	                                  PostgresUtils::QuotePostgresIdentifier(fdw_name));
	if (!options.empty()) {
		query += " OPTIONS (" + FormatOptions(options) + ")";
	}
	transaction.Query(query);
}

void PostgresFdwSecretStorage::EmitCreateUserMapping(PostgresTransaction &transaction, const string &server_name,
                                                     const vector<std::pair<string, string>> &options) {
	string query = StringUtil::Format("CREATE USER MAPPING FOR CURRENT_USER SERVER %s",
	                                  PostgresUtils::QuotePostgresIdentifier(server_name));
	if (!options.empty()) {
		query += " OPTIONS (" + FormatOptions(options) + ")";
	}
	transaction.Query(query);
}

unique_ptr<SecretEntry> PostgresFdwSecretStorage::StoreSecret(unique_ptr<const BaseSecret> secret,
                                                              OnCreateConflict on_conflict,
                                                              optional_ptr<CatalogTransaction> transaction) {
	auto *kv = dynamic_cast<const KeyValueSecret *>(secret.get());
	if (!kv) {
		throw InvalidInputException(
		    "Secret storage '%s' only supports key/value secrets (most DuckDB secret types qualify)", storage_name);
	}
	auto duckdb_name = secret->GetName();
	auto duckdb_type = secret->GetType();
	string server_name = SecretStorageFdw::server_prefix + duckdb_name;

	auto &context = transaction->GetContext();
	auto catalog_ptr = GetPostgresCatalog(context);
	if (!catalog_ptr) {
		throw InvalidInputException("Cannot store secret: database '%s' is not attached", attached_database_name);
	}
	auto &pg_tx = PostgresTransaction::Get(context, *catalog_ptr);

	bool exists = ServerExists(pg_tx, server_name);
	if (exists) {
		if (on_conflict == OnCreateConflict::ERROR_ON_CONFLICT) {
			throw InvalidInputException("Persistent secret with name '%s' already exists in secret storage '%s'!",
			                            duckdb_name, storage_name);
		}
		if (on_conflict == OnCreateConflict::IGNORE_ON_CONFLICT) {
			return nullptr;
		}
		// REPLACE_ON_CONFLICT
		pg_tx.Query(StringUtil::Format("DROP SERVER %s CASCADE", PostgresUtils::QuotePostgresIdentifier(server_name)));
	}

	vector<std::pair<string, string>> srv_opts;
	vector<std::pair<string, string>> um_opts;
	for (auto &entry : kv->secret_map) {
		auto value_str = entry.second.IsNull() ? string() : entry.second.ToString();
		auto key_lower = StringUtil::Lower(entry.first);
		bool is_redact = false;
		for (auto &rk : kv->redact_keys) {
			if (StringUtil::Lower(rk) == key_lower) {
				is_redact = true;
				break;
			}
		}
		if (is_redact) {
			um_opts.emplace_back(key_lower, value_str);
		} else {
			srv_opts.emplace_back(key_lower, value_str);
		}
	}

	EmitCreateServer(pg_tx, server_name, duckdb_type, srv_opts);
	if (!um_opts.empty()) {
		EmitCreateUserMapping(pg_tx, server_name, um_opts);
	}

	auto entry = make_uniq<SecretEntry>(std::move(secret));
	entry->storage_mode = storage_name;
	entry->persist_type = SecretPersistType::PERSISTENT;
	return entry;
}

void PostgresFdwSecretStorage::DropSecretByName(const string &name, OnEntryNotFound on_entry_not_found,
                                                optional_ptr<CatalogTransaction> transaction) {
	auto &context = transaction->GetContext();
	auto catalog_ptr = GetPostgresCatalog(context);
	if (!catalog_ptr) {
		if (on_entry_not_found == OnEntryNotFound::THROW_EXCEPTION) {
			throw InvalidInputException("Cannot drop secret: database '%s' is not attached", attached_database_name);
		}
		return;
	}
	auto &pg_tx = PostgresTransaction::Get(context, *catalog_ptr);

	string server_name = SecretStorageFdw::server_prefix + name;
	if (!ServerExists(pg_tx, server_name)) {
		if (on_entry_not_found == OnEntryNotFound::THROW_EXCEPTION) {
			throw InvalidInputException("Failed to remove non-existent persistent secret '%s' in secret storage '%s'",
			                            name, storage_name);
		}
		return;
	}
	pg_tx.Query(StringUtil::Format("DROP SERVER %s CASCADE", PostgresUtils::QuotePostgresIdentifier(server_name)));
}

} // namespace duckdb
