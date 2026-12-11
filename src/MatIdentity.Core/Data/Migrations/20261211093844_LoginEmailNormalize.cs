using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MatIdentity.Core.Data.Migrations
{
    /// <summary>
    /// The accounts of before into the rules of the e-mail address and the user name (the user name optional and without "@", both unique without regard to case), then the
    /// indexes on lower(...) (<see cref="UserIndexes"/>). A migration of its own: the one before rebuilds the table User at its end, after any SQL of its own.
    /// </summary>
    public partial class LoginEmailNormalize : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            foreach (var statement in UserIndexes.Normalize)
            {
                migrationBuilder.Sql(statement);
            }

            migrationBuilder.Sql(UserIndexes.CreateUsername);
            migrationBuilder.Sql(UserIndexes.CreateEmail);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql($"DROP INDEX IF EXISTS \"{UserIndexes.UsernameIndex}\";");
            migrationBuilder.Sql($"DROP INDEX IF EXISTS \"{UserIndexes.EmailIndex}\";");
        }
    }
}
