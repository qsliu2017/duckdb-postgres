//===----------------------------------------------------------------------===//
//                         DuckDB
//
// postgres_fdw_secret_storage.hpp
//
// Source DuckDB secrets from Postgres FOREIGN SERVER + USER MAPPING rows on a
// designated FDW. Writes from DuckDB translate into CREATE SERVER + CREATE
// USER MAPPING; reads enumerate the same catalog and run options through the
// registered CreateSecretFunction for the server's type.
//
// Naming: DuckDB secret `foo` <-> Postgres server `duckdb_secret_foo`. Only
// servers under the configured FDW whose name starts with the prefix are
// visible.
//
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/main/secret/secret_storage.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "storage/postgres_connection_pool.hpp"

namespace duckdb {

class PostgresCatalog;
class PostgresTransaction;

struct SecretStorageFdw {
	static string default_name;   // "duckdb_secrets"
	static string server_prefix;  // "duckdb_secret_"

	string name;
	bool specified_explicitly;
	bool create_if_missing;

	SecretStorageFdw(string name_p, bool specified_explicitly_p, bool create_if_missing_p);

	// Caller opted out by passing SECRET_STORAGE_FDW '' explicitly.
	bool DisabledByUser() const;
	// SELECT 1 FROM pg_foreign_data_wrapper WHERE fdwname = <name>.
	bool Exists(PostgresConnection &connection);
	// CREATE FOREIGN DATA WRAPPER <name> (no HANDLER, no VALIDATOR). Returns error msg or empty.
	string Create(PostgresConnection &connection);
};

class PostgresFdwSecretStorage : public SecretStorage {
public:
	PostgresFdwSecretStorage(const string &storage_name, string attached_database_name_p, string fdw_name_p);
	~PostgresFdwSecretStorage() override;

	bool IncludeInLookups() override {
		return true;
	}

	static int64_t GetNextTieBreakOffset();

	// SecretStorage API
	unique_ptr<SecretEntry> StoreSecret(unique_ptr<const BaseSecret> secret, OnCreateConflict on_conflict,
	                                    optional_ptr<CatalogTransaction> transaction = nullptr) override;
	vector<SecretEntry> AllSecrets(optional_ptr<CatalogTransaction> transaction = nullptr) override;
	void DropSecretByName(const string &name, OnEntryNotFound on_entry_not_found,
	                      optional_ptr<CatalogTransaction> transaction = nullptr) override;
	SecretMatch LookupSecret(const string &path, const string &type,
	                         optional_ptr<CatalogTransaction> transaction = nullptr) override;
	unique_ptr<SecretEntry> GetSecretByName(const string &name,
	                                        optional_ptr<CatalogTransaction> transaction = nullptr) override;

private:
	struct FdwOption {
		string key;
		string value;
		bool from_user_mapping;
	};
	struct FdwSecretRow {
		string secret_name; // server name minus prefix
		string secret_type; // srvtype
		bool um_visible;    // false -> current role can't read this server's USER MAPPING
		vector<FdwOption> options;
	};

	vector<FdwSecretRow> FetchRows(PostgresTransaction &transaction, optional_ptr<const string> name_filter,
	                               optional_ptr<const string> type_filter);
	unique_ptr<SecretEntry> BuildSecretEntry(ClientContext &context, const FdwSecretRow &row);

	bool ServerExists(PostgresTransaction &transaction, const string &server_name);
	void EmitCreateServer(PostgresTransaction &transaction, const string &server_name, const string &type,
	                      const vector<std::pair<string, string>> &options);
	void EmitCreateUserMapping(PostgresTransaction &transaction, const string &server_name,
	                           const vector<std::pair<string, string>> &options);

	optional_ptr<PostgresCatalog> GetPostgresCatalog(ClientContext &context);

	string attached_database_name;
	string fdw_name;

	static std::atomic<int64_t> next_tie_break_offset;
};

} // namespace duckdb
