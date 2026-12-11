using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MatIdentity.Core.Data.Migrations
{
    /// <inheritdoc />
    public partial class LoginEmailAndMfa : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_User_Username",
                table: "User");

            migrationBuilder.AlterColumn<string>(
                name: "Username",
                table: "User",
                type: "TEXT",
                maxLength: 128,
                nullable: true,
                oldClrType: typeof(string),
                oldType: "TEXT",
                oldMaxLength: 128);

            // The accounts of before into the rules (the user name optional and without "@", both unique without regard to case), then the indexes on lower(...).
            foreach (var statement in UserIndexes.Normalize)
            {
                migrationBuilder.Sql(statement);
            }

            migrationBuilder.Sql(UserIndexes.CreateUsername);
            migrationBuilder.Sql(UserIndexes.CreateEmail);

            migrationBuilder.AddColumn<bool>(
                name: "IsSecurityKey",
                table: "Passkey",
                type: "INTEGER",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "RequireMfa",
                table: "Group",
                type: "INTEGER",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "RequireMfa",
                table: "AppPolicy",
                type: "INTEGER",
                nullable: false,
                defaultValue: false);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql($"DROP INDEX IF EXISTS \"{UserIndexes.UsernameIndex}\";");
            migrationBuilder.Sql($"DROP INDEX IF EXISTS \"{UserIndexes.EmailIndex}\";");
            // A user name is required again: an account without one gets its address (or, without that, its subject).
            migrationBuilder.Sql("UPDATE \"User\" SET \"Username\" = coalesce(\"Email\", \"Subject\") WHERE \"Username\" IS NULL;");

            migrationBuilder.DropColumn(
                name: "IsSecurityKey",
                table: "Passkey");

            migrationBuilder.DropColumn(
                name: "RequireMfa",
                table: "Group");

            migrationBuilder.DropColumn(
                name: "RequireMfa",
                table: "AppPolicy");

            migrationBuilder.AlterColumn<string>(
                name: "Username",
                table: "User",
                type: "TEXT",
                maxLength: 128,
                nullable: false,
                defaultValue: "",
                oldClrType: typeof(string),
                oldType: "TEXT",
                oldMaxLength: 128,
                oldNullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_User_Username",
                table: "User",
                column: "Username",
                unique: true,
                filter: "\"UpdateState\" <> 0");
        }
    }
}
